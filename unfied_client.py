import socket
import json
import tkinter as tk
from tkinter import scrolledtext
from threading import Thread
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
import os


class ClientSelector:
    """İlk pencere: Client 1 mi Client 2 mi seç"""
    def __init__(self):
        self.window = tk.Tk()
        self.window.title("Client Selection")
        self.window.geometry("400x300")
        self.selection = None
        
        title = tk.Label(
            self.window,
            text="Hangi Client'ı Çalıştırmak İstersiniz?",
            font=("Arial", 14, "bold")
        )
        title.pack(pady=30)
        
        btn1 = tk.Button(
            self.window,
            text="CLIENT 1\n(Aktif Taraf - Bağlanır)",
            font=("Arial", 12),
            width=25,
            height=3,
            bg="#4CAF50",
            fg="black",
            command=lambda: self.select("client1")
        )
        btn1.pack(pady=10)
        
        btn2 = tk.Button(
            self.window,
            text="CLIENT 2\n(Pasif Taraf - Bekler)",
            font=("Arial", 12),
            width=25,
            height=3,
            bg="#2196F3",
            fg="black",
            command=lambda: self.select("client2")
        )
        btn2.pack(pady=10)
        
        info = tk.Label(
            self.window,
            text="Not: Client 2'yi önce başlatın, sonra Client 1'i",
            font=("Arial", 9),
            fg="gray"
        )
        info.pack(pady=10)
        
    def select(self, choice):
        self.selection = choice
        self.window.destroy()
        
    def run(self):
        self.window.mainloop()
        return self.selection


class UnifiedClient:
    """Birleştirilmiş Client - Role göre davranır"""
    
    def __init__(self, role):
        self.role = role
        
        self.window = tk.Tk()
        self.window.title(f"Client 1" if role == "client1" else "Client 2")
        self.window.geometry("900x700")
        
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
        self.my_certificate = None
        self.other_certificate = None
        self.master_key = None
        self.session_key = None
        self.shared_secret = None
        self.communication_active = False
        
        if role == "client1":
            self.other_ip = None
            self.listen_port = 5003
            self.send_port = 5002
        else:
            self.other_ip = None
            self.listen_port = 5002
            self.send_port = 5003
            self.server_socket = None
        
        self.setup_gui()
        
    def setup_gui(self):
        bg_color = "#e8f5e9" if self.role == "client1" else "#e3f2fd"
        self.window.configure(bg=bg_color)
        
        # CA bağlantısı
        frame1 = tk.Frame(self.window, bg=bg_color)
        frame1.pack(pady=10, fill='x', padx=10)
        
        tk.Label(frame1, text="CA IP:", bg=bg_color).pack(side='left', padx=5)
        self.ca_ip_entry = tk.Entry(frame1, width=15)
        self.ca_ip_entry.insert(0, "127.0.0.1")
        self.ca_ip_entry.pack(side='left', padx=5)
        
        self.get_cert_btn = tk.Button(
            frame1,
            text="Get Certificate",
            command=self.get_certificate,
            fg="black"
        )
        self.get_cert_btn.pack(side='left', padx=5)
        
        # Role özel
        frame2 = tk.Frame(self.window, bg=bg_color)
        frame2.pack(pady=10, fill='x', padx=10)
        
        if self.role == "client1":
            tk.Label(frame2, text="Client 2 IP:", bg=bg_color).pack(side='left', padx=5)
            self.other_ip_entry = tk.Entry(frame2, width=15)
            self.other_ip_entry.insert(0, "127.0.0.1")
            self.other_ip_entry.pack(side='left', padx=5)
            
            self.action_btn = tk.Button(
                frame2,
                text="Connect & Exchange Keys",
                command=self.client1_connect,
                state='disabled',
                bg="#4CAF50",
                fg="black"
            )
            self.action_btn.pack(side='left', padx=5)
            
        else:
            self.action_btn = tk.Button(
                frame2,
                text="Start Listener (Wait for Client 1)",
                command=self.client2_listen,
                state='disabled',
                bg="#2196F3",
                fg="black"
            )
            self.action_btn.pack(side='left', padx=5)
        
        # Status
        self.status_label = tk.Label(
            self.window,
            text=f"Status: Not connected ({'Client 1' if self.role == 'client1' else 'Client 2'})",
            font=("Arial", 10),
            bg=bg_color
        )
        self.status_label.pack(pady=5)
        
        # Chat alanı
        tk.Label(
            self.window,
            text="Chat Messages:",
            font=("Arial", 9, "bold"),
            bg=bg_color
        ).pack(pady=(5,0))

        self.chat_area = scrolledtext.ScrolledText(
            self.window,
            width=100,
            height=12,
            state='disabled',
            bg='#f0f0f0',
            font=("Arial", 9)
        )
        self.chat_area.pack(pady=5, padx=10)

        # Log alanı
        tk.Label(
            self.window,
            text="System Log:",
            font=("Arial", 9, "bold"),
            bg=bg_color
        ).pack(pady=(5,0))

        self.log_area = scrolledtext.ScrolledText(
            self.window,
            width=100,
            height=8,
            state='disabled',
            font=("Courier New", 8)
        )
        self.log_area.pack(pady=5, padx=10)
        
        # Mesaj gönderme
        frame3 = tk.Frame(self.window, bg=bg_color)
        frame3.pack(pady=10, fill='x', padx=10)
        
        self.message_entry = tk.Entry(frame3, width=70)
        self.message_entry.pack(side='left', padx=5)
        self.message_entry.bind('<Return>', lambda e: self.send_message())
        
        self.send_btn = tk.Button(
            frame3,
            text="Send Message",
            command=self.send_message,
            state='disabled',
            fg="black"
        )
        self.send_btn.pack(side='left', padx=5)
        
    def log(self, message):
        self.log_area.config(state='normal')
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_area.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_area.see(tk.END)
        self.log_area.config(state='disabled')
        
    def add_chat_message(self, message, sender="Me"):
        self.chat_area.config(state='normal')
        timestamp = datetime.now().strftime("%H:%M:%S")
        other_name = "Client 2" if self.role == "client1" else "Client 1"
        
        if sender == "Me":
            self.chat_area.insert(tk.END, f"[{timestamp}] You: {message}\n", "me")
        else:
            self.chat_area.insert(tk.END, f"[{timestamp}] {other_name}: {message}\n", "other")
        
        self.chat_area.tag_config("me", foreground="blue", font=("Arial", 9, "bold"))
        self.chat_area.tag_config("other", foreground="green", font=("Arial", 9, "bold"))
        self.chat_area.see(tk.END)
        self.chat_area.config(state='disabled')
        
    def get_certificate(self):
        try:
            ca_ip = self.ca_ip_entry.get()
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect((ca_ip, 5000))
            
            public_pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            subject_id = "Client1" if self.role == "client1" else "Client2"
            cert_request = {
                'subject_id': subject_id,
                'public_key': public_pem.decode('utf-8')
            }
            
            client.send(json.dumps(cert_request).encode('utf-8'))
            data = client.recv(4096).decode('utf-8')
            self.my_certificate = json.loads(data)
            
            self.log(f"Certificate received from CA")
            self.log(f"Serial: {self.my_certificate['serial_number']}")
            
            client.close()
            self.action_btn.config(state='normal')
            
        except Exception as e:
            self.log(f"Error: {e}")
            
    def client1_connect(self):
        try:
            self.other_ip = self.other_ip_entry.get()
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect((self.other_ip, 5001))
            
            client.send(json.dumps(self.my_certificate).encode('utf-8'))
            self.log("Sent certificate to Client 2")
            
            data = client.recv(4096).decode('utf-8')
            self.other_certificate = json.loads(data)
            self.log("Received certificate from Client 2")
            
            self.shared_secret = os.urandom(32)
            
            other_public_key = serialization.load_pem_public_key(
                self.other_certificate['subject_public_key'].encode('utf-8'),
                backend=default_backend()
            )
            
            encrypted_secret = other_public_key.encrypt(
                self.shared_secret,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            client.send(encrypted_secret)
            self.log("Sent encrypted shared secret to Client 2")
            
            self.derive_keys()
            
            client.close()
            self.finalize_connection()
            
        except Exception as e:
            self.log(f"Error: {e}")
            
    def client2_listen(self):
        self.action_btn.config(state='disabled')
        self.log("Listening on port 5001 for Client 1...")
        self.status_label.config(text="Status: Waiting for Client 1")
        
        Thread(target=self.client2_accept, daemon=True).start()
        
    def client2_accept(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('0.0.0.0', 5001))
            self.server_socket.listen(1)
            
            client_socket, address = self.server_socket.accept()
            self.other_ip = address[0]
            
            data = client_socket.recv(4096).decode('utf-8')
            self.other_certificate = json.loads(data)
            self.log("Received certificate from Client 1")
            
            client_socket.send(json.dumps(self.my_certificate).encode('utf-8'))
            self.log("Sent certificate to Client 1")
            
            encrypted_secret = client_socket.recv(4096)
            self.log("Received encrypted shared secret from Client 1")
            
            self.shared_secret = self.private_key.decrypt(
                encrypted_secret,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            self.derive_keys()
            
            client_socket.close()
            self.server_socket.close()
            
            self.window.after(0, self.finalize_connection)
            
        except Exception as e:
            self.log(f"Error: {e}")
            
    def derive_keys(self):
        digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
        digest.update(self.shared_secret)
        digest.update(b"master-key-salt")
        self.master_key = digest.finalize()
        self.log(f"Master Key (Km): {self.master_key.hex()}")
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'session-key-derivation',
            backend=default_backend()
        )
        self.session_key = hkdf.derive(self.master_key)
        self.log(f"Session Key (Ks): {self.session_key.hex()}")
        
    def finalize_connection(self):
        self.status_label.config(text="Status: Keys derived, ready to communicate")
        self.send_btn.config(state='normal')
        self.communication_active = True
        Thread(target=self.receive_messages, daemon=True).start()
        
    def send_message(self):
        message = self.message_entry.get()
        if not message or not self.communication_active:
            return
            
        try:
            # Önce mesajı arayüzde göster ve giriş kutusunu temizle
            self.add_chat_message(message, "Me")
            self.message_entry.delete(0, tk.END) # Bu satırı try bloğunun başına çekin
            
            iv = os.urandom(16)
            cipher = Cipher(
                algorithms.AES(self.session_key),
                modes.CBC(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()
            
            message_bytes = message.encode('utf-8')
            padding_length = 16 - (len(message_bytes) % 16)
            padded_message = message_bytes + bytes([padding_length] * padding_length)
            
            encrypted = encryptor.update(padded_message) + encryptor.finalize()
            final_data = iv + encrypted
            
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Zaman aşımı ekleyerek donmaları önleyin
            client.settimeout(2.0) 
            client.connect((self.other_ip, self.send_port))
            client.send(final_data)
            client.close()
            
            self.log(f"Sent: '{message}' (encrypted)")
            
        except Exception as e:
            self.log(f"Send error (Connection failed): {e}")
            
    def receive_messages(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', self.listen_port))
        server.listen(5)
        self.log(f"Listening for messages on port {self.listen_port}")
        
        while self.communication_active:
            try:
                client_socket, address = server.accept()
                encrypted_data = client_socket.recv(4096)
                client_socket.close()
                
                iv = encrypted_data[:16]
                encrypted = encrypted_data[16:]
                
                cipher = Cipher(
                    algorithms.AES(self.session_key),
                    modes.CBC(iv),
                    backend=default_backend()
                )
                decryptor = cipher.decryptor()
                
                padded_message = decryptor.update(encrypted) + decryptor.finalize()
                padding_length = padded_message[-1]
                message = padded_message[:-padding_length].decode('utf-8')
                
                self.window.after(0, lambda m=message: self.add_chat_message(m, "Other"))
                self.window.after(0, lambda m=message: self.log(f"Received: '{m}' (decrypted)"))
                
            except Exception as e:
                if self.communication_active:
                    self.log(f"Receive error: {e}")
                    
    def run(self):
        self.window.mainloop()


if __name__ == "__main__":
    selector = ClientSelector()
    selected_role = selector.run()
    
    if selected_role:
        client = UnifiedClient(selected_role)
        client.run()
