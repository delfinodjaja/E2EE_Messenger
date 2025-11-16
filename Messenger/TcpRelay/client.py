# TcpRelay/client.py
import socket
import threading
import pickle
from collections import defaultdict


class TCPClientService:

    def __init__(self, server_host='127.0.0.1', server_port=55555):
        self.server_host = server_host
        self.server_port = server_port
        self.active_clients = {}
        self.message_store = defaultdict(list)
        self.lock = threading.Lock()

    def connect_user(self, username):
        with self.lock:
            if username in self.active_clients:
                return

        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((self.server_host, self.server_port))
        client_socket.send(pickle.dumps({"username": username}))

        with self.lock:
            self.active_clients[username] = client_socket

        threading.Thread(target=self.listen_server, args=(username, client_socket), daemon=True).start()

    def listen_server(self, username, client_socket):
        while True:
            try:
                data = client_socket.recv(4096)
                if data:
                    message = pickle.loads(data)
                    print(f"[{username}] Received: {message}")

                    if 'from' in message and 'message' in message:
                        from_user = message['from']
                        conv_key = tuple(sorted([username, from_user]))

                        with self.lock:
                            self.message_store[conv_key].append({
                                'sender': from_user,
                                'receiver': username,
                                'text': message['message'],
                                'timestamp': message.get('timestamp', str(threading.current_thread().ident))
                            })
                        print(f"Stored message from {from_user} to {username} in memory")
            except Exception as e:
                print(f"[{username}] Listen error: {e}")
                break

        with self.lock:
            if username in self.active_clients:
                del self.active_clients[username]
        client_socket.close()

    def send_message(self, from_user, to_user, message):
        with self.lock:
            if from_user not in self.active_clients:
                raise Exception(f"{from_user} is not connected")
            client_socket = self.active_clients[from_user]
            payload = {"to": to_user, "message": message}
            client_socket.send(pickle.dumps(payload))

        conv_key = tuple(sorted([from_user, to_user]))
        import time
        with self.lock:
            self.message_store[conv_key].append({
                'sender': from_user,
                'receiver': to_user,
                'text': message,
                'timestamp': str(int(time.time() * 1000))
            })
        print(f"Stored sent message from {from_user} to {to_user} in memory")

    def get_messages(self, user1, user2):
        conv_key = tuple(sorted([user1, user2]))
        with self.lock:
            return list(self.message_store[conv_key])

    def is_connected(self, username):
        with self.lock:
            return username in self.active_clients

    def clear_messages(self, user1, user2):
        conv_key = tuple(sorted([user1, user2]))
        with self.lock:
            if conv_key in self.message_store:
                del self.message_store[conv_key]