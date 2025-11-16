import base64
import json
import sys
import time
import hashlib
import hmac
import binascii
from pathlib import Path
from django.views.decorators.csrf import csrf_exempt

parent_dir = Path(__file__).parent.parent
sys.path.insert(0, str(parent_dir))

from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect
from .forms import addFriends
from .models import Friends
from django.contrib.auth.models import User
from django.contrib import messages
from TcpRelay.client import TCPClientService
from django.http import StreamingHttpResponse, JsonResponse
from .forms import UserRegistrationForm, Login
from e2ee import DH, Rachet, Translate

client = TCPClientService()
dh = DH.DH()
rachet = Rachet.Rachet()
translate = Translate.Translate()

ratchet_sessions = {}
decrypted_message_cache = {}
sent_message_cache = {}  # Cache for messages we sent


def get_conversation_dh_params(conversation_key):
    SAFE_PRIMES = [15485863, 32452843, 49979687, 67867967, 86028121]
    prime_index = int(hashlib.sha256(conversation_key.encode()).hexdigest()[:8], 16) % len(SAFE_PRIMES)
    return 2, SAFE_PRIMES[prime_index]


def bytes_from_hex(hex_string):
    """Safely convert hex string to bytes, handling odd-length strings"""
    if len(hex_string) % 2 != 0:
        hex_string = '0' + hex_string
    return bytes.fromhex(hex_string)


def ensure_ratchet_initialized(username, friend):
    """Initialize ratchet session if it doesn't exist"""
    if (username not in ratchet_sessions or
            friend not in ratchet_sessions[username] or
            not ratchet_sessions[username][friend].get('initialized')):
        init_ratchet_session(username, friend)


def init_ratchet_session(username, friend):
    """Initialize ratchet session with proper chain assignment"""
    if username not in ratchet_sessions:
        ratchet_sessions[username] = {}

    conversation_key = f"{min(username, friend)}:{max(username, friend)}"
    base, modulo = get_conversation_dh_params(conversation_key)

    shared_secret_bytes = hashlib.sha256(f"{conversation_key}:shared_secret".encode()).digest()[:16]
    shared_secret = int.from_bytes(shared_secret_bytes, 'big')

    is_initiator = username == min(username, friend)

    master_key = hashlib.sha256(f"{conversation_key}:master_key".encode()).digest()

    master_send = int.from_bytes(
        hmac.new(master_key, b'send_chain', hashlib.sha256).digest()[:16], 'big'
    )
    master_recv = int.from_bytes(
        hmac.new(master_key, b'recv_chain', hashlib.sha256).digest()[:16], 'big'
    )

    if is_initiator:
        send_chain = master_send
        recv_chain = master_recv
    else:
        send_chain = master_recv
        recv_chain = master_send

    ratchet_sessions[username][friend] = {
        'root_key': shared_secret,
        'send_chain': send_chain,
        'recv_chain': recv_chain,
        'dh_private': dh.generate_private_key(),
        'dh_public': None,
        'remote_dh_public': None,
        'send_count': 0,
        'recv_count': 0,
        'base': base,
        'modulo': modulo,
        'initialized': True,
        'is_initiator': is_initiator,
        'direction': f"{username}→{friend}"
    }


def advance_chain(chain_value):
    """Consistently advance chain for both encryption and decryption"""
    chain_bytes = chain_value.to_bytes(16, 'big')
    new_chain_bytes = hmac.new(chain_bytes, b'Chain-Advance', hashlib.sha256).digest()[:16]
    new_chain = int.from_bytes(new_chain_bytes, 'big')
    return new_chain


def kdf_wrapper(chain_value):
    """Wrapper for KDF that ensures we get proper AES key bytes"""
    try:
        result = rachet.kdf(chain_value)

        if isinstance(result, str):
            if len(result) % 2 == 0:
                try:
                    return bytes.fromhex(result)
                except ValueError:
                    return result.encode('utf-8')
            else:
                return result.encode('utf-8')
        elif isinstance(result, int):
            return result.to_bytes(32, 'big')
        elif isinstance(result, bytes):
            return result
        else:
            return str(result).encode('utf-8')

    except Exception:
        return chain_value.to_bytes(32, 'big')


def encrypt_message(username, friend, plaintext):
    ensure_ratchet_initialized(username, friend)
    session = ratchet_sessions[username][friend]

    message_key_bytes = kdf_wrapper(session['send_chain'])

    try:
        ciphertext = translate.encrypt(plaintext, message_key_bytes)

        if isinstance(ciphertext, bytes):
            ciphertext_str = ciphertext.decode('utf-8')
        else:
            ciphertext_str = str(ciphertext)

    except Exception as e:
        raise Exception(f"Encryption failed: {str(e)}")

    encrypted_msg = {
        'dh_public': session['dh_public'],
        'send_count': session['send_count'],
        'ciphertext': ciphertext_str,
        'sender': username,
        'receiver': friend,
        'timestamp': time.time()
    }

    # Cache the plaintext so we can display it later
    if username not in sent_message_cache:
        sent_message_cache[username] = {}
    if friend not in sent_message_cache[username]:
        sent_message_cache[username][friend] = {}

    # Use ciphertext as key to store plaintext
    sent_message_cache[username][friend][ciphertext_str] = plaintext

    session['send_chain'] = advance_chain(session['send_chain'])
    session['send_count'] += 1

    return json.dumps(encrypted_msg)


def decrypt_message(username, friend, encrypted_data):
    """Decrypt a message - handles both received and sent messages"""
    ensure_ratchet_initialized(username, friend)
    session = ratchet_sessions[username][friend]

    if isinstance(encrypted_data, str):
        try:
            msg = json.loads(encrypted_data)
        except json.JSONDecodeError:
            return "[Invalid message format]"
    else:
        msg = encrypted_data

    if 'ciphertext' not in msg:
        return "[No encrypted content]"

    ciphertext_str = msg['ciphertext']

    if not ciphertext_str:
        return "[Empty message]"

    msg_sender = msg.get('sender', '')

    # Check if this is our own sent message - check cache first
    if msg_sender == username:
        if (username in sent_message_cache and
                friend in sent_message_cache[username] and
                ciphertext_str in sent_message_cache[username][friend]):
            return sent_message_cache[username][friend][ciphertext_str]
        # If not in cache, we can't decrypt (it was encrypted with send_chain which already advanced)
        return "[Own message - not in cache]"

    # This is a message FROM friend - use recv_chain
    cache_key = hashlib.md5(json.dumps(msg, sort_keys=True).encode()).hexdigest()
    if (username in decrypted_message_cache and
            friend in decrypted_message_cache[username] and
            cache_key in decrypted_message_cache[username][friend]):
        return decrypted_message_cache[username][friend][cache_key]

    message_key_bytes = kdf_wrapper(session['recv_chain'])

    try:
        ciphertext_bytes = ciphertext_str.encode('utf-8')
        plaintext = translate.decrypt(ciphertext_bytes, message_key_bytes)

        if plaintext and plaintext.strip():
            if username not in decrypted_message_cache:
                decrypted_message_cache[username] = {}
            if friend not in decrypted_message_cache[username]:
                decrypted_message_cache[username][friend] = {}

            decrypted_message_cache[username][friend][cache_key] = plaintext

            # Advance recv_chain only after successfully decrypting friend's message
            session['recv_chain'] = advance_chain(session['recv_chain'])
            session['recv_count'] += 1

            return plaintext
        else:
            return "[Empty message content]"

    except Exception as e:
        return "[Unable to decrypt message]"


@csrf_exempt
@login_required
def get_messages_view(request):
    if request.method == "GET":
        friend_username = request.GET.get("friend")
        if not friend_username:
            return JsonResponse({"status": "error", "detail": "No friend specified"})

        try:
            current_user = request.user.username

            server_messages = client.get_messages(current_user, friend_username)

            all_messages = []

            # Process ALL messages from server (both sent and received)
            for server_msg in server_messages:
                sender = server_msg.get('sender', '')
                msg_data = server_msg.get('text', '')

                if msg_data:
                    try:
                        # decrypt_message now handles both sent and received
                        decrypted_text = decrypt_message(current_user, friend_username, msg_data)

                        # Format message based on who sent it
                        if sender == current_user:
                            display_text = f"You: {decrypted_text}"
                        else:
                            display_text = f"{friend_username}: {decrypted_text}"

                        all_messages.append({
                            'sender': sender,
                            'text': display_text,
                            'timestamp': server_msg.get('timestamp', '')
                        })
                    except Exception:
                        all_messages.append({
                            'sender': sender,
                            'text': f"{sender}: [Decryption failed]",
                            'timestamp': server_msg.get('timestamp', '')
                        })

            all_messages.sort(key=lambda x: x['timestamp'])

            return JsonResponse({"status": "success", "messages": all_messages})

        except Exception as e:
            return JsonResponse({"status": "error", "detail": str(e)})


@csrf_exempt
@login_required
def send_message_view(request):
    if request.method == "POST":
        from_user = request.user.username
        to_user = request.POST.get("to")
        message = request.POST.get("message")

        try:
            if not client.is_connected(from_user):
                client.connect_user(from_user)

            encrypted_message = encrypt_message(from_user, to_user, message)
            client.send_message(from_user, to_user, encrypted_message)

            return JsonResponse({"status": "sent"})
        except Exception:
            return JsonResponse({"status": "error", "detail": "Message encryption failed. Message not sent."})


@csrf_exempt
@login_required
def message_stream(request):
    friend_username = request.GET.get('friend')
    if not friend_username:
        return JsonResponse({"error": "No friend specified"}, status=400)

    def event_stream():
        last_message_count = 0
        heartbeat_counter = 0

        yield f'data: {json.dumps({"status": "connected"})}\n\n'

        ensure_ratchet_initialized(request.user.username, friend_username)

        try:
            while True:
                try:
                    encrypted_messages = client.get_messages(request.user.username, friend_username)
                    current_count = len(encrypted_messages)

                    if current_count > last_message_count:
                        new_messages = encrypted_messages[last_message_count:]
                        decrypted_messages = []

                        for enc_msg in new_messages:
                            try:
                                msg_data = enc_msg.get('text', '')
                                sender = enc_msg.get('sender', '')
                                if msg_data:
                                    decrypted_text = decrypt_message(request.user.username, friend_username, msg_data)

                                    if sender == request.user.username:
                                        display_text = f"You: {decrypted_text}"
                                    else:
                                        display_text = f"{friend_username}: {decrypted_text}"

                                    decrypted_messages.append({
                                        'sender': sender,
                                        'text': display_text,
                                        'timestamp': enc_msg.get('timestamp', '')
                                    })
                            except Exception:
                                decrypted_messages.append({
                                    'sender': enc_msg.get('sender', ''),
                                    'text': '[Decryption failed]',
                                    'timestamp': enc_msg.get('timestamp', '')
                                })

                        yield f'data: {json.dumps({"status": "success", "messages": decrypted_messages, "count": current_count})}\n\n'
                        last_message_count = current_count

                    heartbeat_counter += 1
                    if heartbeat_counter >= 15:
                        yield ':heartbeat\n\n'
                        heartbeat_counter = 0

                    time.sleep(1)

                except GeneratorExit:
                    break
                except Exception as e:
                    yield f'data: {json.dumps({"error": str(e)})}\n\n'
                    time.sleep(1)

        except GeneratorExit:
            pass

    response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
    response['Cache-Control'] = 'no-cache'
    response['X-Accel-Buffering'] = 'no'
    return response


@csrf_exempt
def auth_view(request):
    login_form = Login(request, data=request.POST or None)
    register_form = UserRegistrationForm(request.POST or None)

    if request.user.is_authenticated:
        return redirect('kongwa/')

    if 'login_submit' in request.POST and login_form.is_valid():
        user = login_form.get_user()
        login(request, user)
        client.connect_user(user.username)
        return redirect('kongwa/')

    elif 'register_submit' in request.POST and register_form.is_valid():
        user = register_form.save()
        login(request, user)
        client.connect_user(user.username)
        return redirect('kongwa/')

    return render(request, 'signup.html', {'login_form': login_form, 'register_form': register_form})


@csrf_exempt
@login_required
def messenger_view(request):
    friends = Friends.objects.filter(user=request.user).select_related('friend_email')
    add_friend_form = addFriends()

    if not client.is_connected(request.user.username):
        client.connect_user(request.user.username)

    return render(request, 'main.html', {'friends': friends, 'add_friend_form': add_friend_form})


@csrf_exempt
@login_required
def add_friend(request):
    if request.method == 'POST':
        form = addFriends(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']

            if email == request.user.email:
                messages.error(request, "You cannot add yourself as a friend.")
                return redirect('messenger')

            try:
                friend_user = User.objects.get(email=email)
            except User.DoesNotExist:
                messages.error(request, "No user found with that email address.")
                return redirect('messenger')

            if Friends.objects.filter(user=request.user, friend_email=friend_user).exists():
                messages.error(request, "You are already friends with this user.")
                return redirect('messenger')

            Friends.objects.create(user=request.user, friend_email=friend_user)
            Friends.objects.get_or_create(user=friend_user, friend_email=request.user)

            messages.success(request, f"Friend request sent to {friend_user.get_full_name() or friend_user.username}!")
            return redirect('messenger')

    return redirect('messenger')