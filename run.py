
import os, socket, threading, time, uuid
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256
from base64 import b64encode, b64decode

#config
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 5000
AES_KEY_SIZE = 32  # 256 bits

#aux

def pad(data):
    pad_len = 16 - len(data) % 16
    return data + bytes([pad_len])*pad_len

def unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]

def aes_encrypt(key, plaintext):
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext))
    return ciphertext, iv

def aes_decrypt(key, ciphertext, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext))

def generate_rsa_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    with open("server_priv.pem", "wb") as f: f.write(private_key)
    with open("server_pub.pem", "wb") as f: f.write(public_key)
    print("RSA keys generated.")

def rsa_encrypt(data, pub_path="server_pub.pem"):
    pub_key = RSA.import_key(open(pub_path).read())
    cipher_rsa = PKCS1_OAEP.new(pub_key)
    return cipher_rsa.encrypt(data)

def rsa_decrypt(ciphertext, priv_path="server_priv.pem"):
    priv_key = RSA.import_key(open(priv_path).read())
    cipher_rsa = PKCS1_OAEP.new(priv_key)
    return cipher_rsa.decrypt(ciphertext)

def generate_hmac(data, key):
    h = HMAC.new(key, digestmod=SHA256)
    h.update(data)
    return h.digest()

def verify_hmac(data, key, tag):
    h = HMAC.new(key, digestmod=SHA256)
    h.update(data)
    h.verify(tag)

#server
def start_server():
    s = socket.socket()
    s.bind((SERVER_HOST, SERVER_PORT))
    s.listen(1)
    print(f"[Servidor] Esperando conexión en {SERVER_HOST}:{SERVER_PORT} ...")
    conn, addr = s.accept()
    print(f"[Servidor] Conectado con {addr}")

    # Recibe datos del cliente
    enc_aes_key = conn.recv(512)
    aes_key = rsa_decrypt(enc_aes_key)
    iv = conn.recv(16)
    ciphertext_size = int.from_bytes(conn.recv(4), 'big')
    ciphertext = conn.recv(ciphertext_size)
    tag = conn.recv(32)
    nonce = conn.recv(36)

    #se verifica el nonce
    if nonce in seen_nonces:
        print("[Servidor] ¡Ataque de repetición detectado!")
        conn.close()
        s.close()
        return
    seen_nonces.add(nonce)

    #se verifica el HMAC
    try:
        verify_hmac(ciphertext, aes_key, tag)
        plaintext = aes_decrypt(aes_key, ciphertext, iv)
        with open("received_mensaje_socket.txt", "wb") as f:
            f.write(plaintext)
        print("[Servidor] Archivo recibido y verificado correctamente.")
    except ValueError:
        print("[Servidor] Error: Clave incorrecta.")

    conn.close()
    s.close()

#parte cliente 
def start_client():
    time.sleep(1)  
    s = socket.socket()
    s.connect((SERVER_HOST, SERVER_PORT))
    print("[Cliente] se ha conectado al servidor.")

    # Generar clave AES
    aes_key = get_random_bytes(AES_KEY_SIZE)
    with open("mensaje_socket.txt", "wb") as f:
        f.write(b" Mensaje de prueba cifrado con AES-HMAC.")

    plaintext = open("mensaje_socket.txt", "rb").read()
    ciphertext, iv = aes_encrypt(aes_key, plaintext)
    tag = generate_hmac(ciphertext, aes_key)
    nonce = str(uuid.uuid4()).encode()

    enc_aes_key = rsa_encrypt(aes_key)

    #envio de datos
    s.sendall(enc_aes_key)
    s.sendall(iv)
    s.sendall(len(ciphertext).to_bytes(4,'big'))
    s.sendall(ciphertext)
    s.sendall(tag)
    s.sendall(nonce)
    print("[Cliente] Archivo y clave enviados correctamente.")

    s.close()

#main
if __name__ == "__main__":
    if not os.path.exists("server_priv.pem"):
        generate_rsa_keys()

    seen_nonces = set()

    server_thread = threading.Thread(target=start_server)
    server_thread.start()
    start_client()
    server_thread.join()

    print("\n Completado.")
    if os.path.exists("received_mensaje_socket.txt"):
        print(open("received_mensaje_socket.txt","r",errors="ignore").read())
