import socket
import threading
import pickle
import time
from collections import defaultdict

active_clients = {}
offline_messages = defaultdict(list)
client_lock = threading.Lock()


def safe_unpickle(data):
    """Safely deserialize data with validation"""
    try:
        obj = pickle.loads(data)
        if not isinstance(obj, dict):
            return None
        # Only allow simple types
        for key, value in obj.items():
            if not isinstance(key, (str, int)) or not isinstance(value, (str, int, float, list, dict, type(None))):
                return None
        return obj
    except:
        return None


def handle_client(client_socket, addr):
    username = None

    try:
        # Receive initialization
        data = client_socket.recv(4096)
        if not data or len(data) > 4096:
            client_socket.close()
            return

        init = safe_unpickle(data)
        if not init:
            client_socket.close()
            return

        username = init.get("username")
        if not username or not isinstance(username, str) or len(username) > 50:
            client_socket.close()
            return

        print(f"{username} connected from {addr}")

        with client_lock:
            active_clients[username] = client_socket

            # Send offline messages
            if username in offline_messages:
                for msg in offline_messages[username][:100]:  # Limit to 100
                    try:
                        client_socket.send(pickle.dumps(msg))
                    except:
                        break
                offline_messages[username] = []

        # Handle incoming messages
        while True:
            data = client_socket.recv(4096)
            if not data:
                break

            if len(data) > 4096:
                continue

            message = safe_unpickle(data)
            if not message:
                continue

            recipient = message.get("to")
            if not recipient or not isinstance(recipient, str) or len(recipient) > 50:
                continue

            # Validate message content
            msg_content = message.get("message")
            if not msg_content or not isinstance(msg_content, str) or len(msg_content) > 100000:
                continue

            # ADD sender and timestamp to the message
            message["from"] = username
            message["timestamp"] = str(int(time.time() * 1000))

            print(f"[{username} → {recipient}] Forwarding message")

            # Forward or store message
            with client_lock:
                if recipient in active_clients:
                    try:
                        active_clients[recipient].send(pickle.dumps(message))
                        print(f"[{username} → {recipient}] Delivered")
                    except Exception as e:
                        print(f"[{username} → {recipient}] Send failed: {e}")
                        # Store offline if send fails
                        if len(offline_messages[recipient]) < 1000:
                            offline_messages[recipient].append(message)
                        # Remove disconnected client
                        if recipient in active_clients:
                            del active_clients[recipient]
                else:
                    # Store for offline delivery
                    if len(offline_messages[recipient]) < 1000:
                        offline_messages[recipient].append(message)
                    print(f"[{username} → {recipient}] Stored offline")

    except Exception as e:
        print(f"Error handling {username}: {e}")

    finally:
        with client_lock:
            if username and username in active_clients:
                del active_clients[username]

        try:
            client_socket.close()
        except:
            pass

        if username:
            print(f"{username} disconnected.")


def start_server(host='0.0.0.0', port=8888):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    print(f"Server listening on {host}:{port}")

    while True:
        try:
            client_socket, addr = server.accept()
            client_socket.settimeout(300)  # 5 minute timeout
            thread = threading.Thread(target=handle_client, args=(client_socket, addr))
            thread.daemon = True
            thread.start()
        except Exception as e:
            print(f"Accept error: {e}")


