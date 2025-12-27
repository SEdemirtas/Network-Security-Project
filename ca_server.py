import socket
import json
import tkinter as tk
from tkinter import scrolledtext
from threading import Thread
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import uuid

class CertificateAuthority:
    def __init__(self):
        self.window = tk.Tk()
        self.window.title("Certificate Authority")
        self.window.geometry("700x500")
        
        
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
        self.setup_gui()
        
    def setup_gui(self):
       
        self.start_btn = tk.Button(
            self.window, 
            text="Start CA Server",
            command=self.start_server,
            height=2,
            width=20
        )
        self.start_btn.pack(pady=10)
        
        
        self.status_label = tk.Label(
            self.window,
            text="Status: Stopped",
            font=("Arial", 10)
        )
        self.status_label.pack()
        
        
        self.log_area = scrolledtext.ScrolledText(
            self.window,
            width=80,
            height=25,
            state='disabled'
        )
        self.log_area.pack(pady=10, padx=10)
        
    def log(self, message):
        self.log_area.config(state='normal')
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_area.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_area.see(tk.END)
        self.log_area.config(state='disabled')
        
    def start_server(self):
        self.start_btn.config(state='disabled')
        self.status_label.config(text="Status: Running on port 5000")
        self.log("CA Server started on port 5000")
        
        thread = Thread(target=self.run_server, daemon=True)
        thread.start()
        
    def run_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', 5000))
        server.listen(5)
        
        while True:
            try:
                client_socket, address = server.accept()
                Thread(target=self.handle_client, args=(client_socket,), daemon=True).start()
            except Exception as e:
                self.log(f"Error: {e}")
                
    def handle_client(self, client_socket):
        try:
            data = client_socket.recv(4096).decode('utf-8')
            cert_request = json.loads(data)
            
            self.log(f"Certificate request from: {cert_request['subject_id']}")
            
            
            certificate = self.generate_certificate(cert_request)
            
            
            response = json.dumps(certificate)
            client_socket.send(response.encode('utf-8'))
            
            self.log(f"Certificate issued to: {cert_request['subject_id']}")
            
        except Exception as e:
            self.log(f"Client handling error: {e}")
        finally:
            client_socket.close()
            
    def generate_certificate(self, request):
        serial_number = str(uuid.uuid4())
        valid_from = datetime.utcnow()
        valid_to = valid_from + timedelta(days=365)
        
        
        cert_data = f"{serial_number}|{request['subject_id']}|{request['public_key']}|{valid_from.isoformat()}|{valid_to.isoformat()}"
        
        
        signature = self.private_key.sign(
            cert_data.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        
        ca_public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        certificate = {
            'serial_number': serial_number,
            'subject_id': request['subject_id'],
            'subject_public_key': request['public_key'],
            'algorithm_id': 'RSA-2048',
            'valid_from': valid_from.isoformat(),
            'valid_to': valid_to.isoformat(),
            'ca_signature': signature.hex(),
            'ca_public_key': ca_public_pem.decode('utf-8')
        }
        
        return certificate
        
    def run(self):
        self.window.mainloop()

if __name__ == "__main__":
    ca = CertificateAuthority()
    ca.run()