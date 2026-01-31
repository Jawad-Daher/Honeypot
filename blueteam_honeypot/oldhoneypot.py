import socket
from datetime import datetime

HOST = "127.0.0.1"
PORT = 22

log_file = "ssh_honeypot.log"

def log(data):
	with open(log_file,"a") as f:
		f.write(data+ "\n")

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind((HOST,PORT))
server.listen(5)

print(f"[*] SSH Honeypot running on port {PORT} ...")

while True:
	client, addr = server.accept()
	ip = addr[0]
	print(f"[!] Connection from {ip}")
	
	log(f"\n[{datetime.now()}] Connecion from {ip}")
	
	client.send(b"SSH-2.0-OpenSSH_7.4\r\n")

	try:
		client.send(b"Username: ")
		username = client.recv(1024).decode().strip()
		
		client.send(b"Password: ")
		password = client.recv(1024).decode().strip()
		
		log(f"Username: {username}")
		log(f"Password: {password}")
		
		client.send(b"\nAuthentication failed.\n")
	except:
		pass
	client.close()
