# From the documentation webpage, under THE HAZARDOUS MATERIALS LAYER on the left
# of the webpage, we will use:
# Primitives -> Asymmetric algorithms -> RSA for key generation, digital signature, and
#   encryption/decryption.
# Primitives -> Message digests (Hashing) for providing a hash function to digital signatures.
# Primitives -> Asymmetric algorithms -> Diffie-Hellman key exchange (with forward secrecy)
#   to generate a shared secret over an insecure communication channel.
# Primitives -> Authenticated encryption -> AESGCM for symmetric encryption and decryption using
#   AES with GCM mode of operation.
# Primitives -> Serialization for creating raw bytes from objects. These raw bytes can be transmitted
#   over insecure communication channel.

import secrets
import socket
import struct
import time
import json
import base64
import os
import select
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================================
# This function receives a complete JSON message from a socket connection.
#
# Inputs:
#     sock: The socket connection used to receive the message
#
# Returns:
#     The received JSON message decoded into a Python dictionary
# ============================================================================
def receive_message(sock):
    raw_len = b""
    while len(raw_len) < 4:
        chunk = sock.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("Socket closed while reading length.")
        raw_len += chunk

    msg_len = struct.unpack("!I", raw_len)[0]
    data = b""
    while len(data) < msg_len:
        chunk = sock.recv(msg_len - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while reading payload.")
        data += chunk

    return json.loads(data.decode("utf-8"))


# ===================================================================
# Setup Phase: Using pre-defined Diffie-Hellman parameters for both
#              the server and the client
#              RFC 3526 , 2048-bit MODP Group
# ===================================================================
known_g = 2     # Standard generator
known_p = int(  # known prime
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
    )
parameters = dh.DHParameterNumbers(known_p, known_g).parameters()

# =================================================================
# This function generates an ephemeral DH public-private key pair.
# A pre-defined DH parameters are used when generating the key pair.
#
# Returns:
# - Private key as an instance/object
# - Public key in bytes. These raw bytes in DER format will be sent
#  to the peer. The public key has a structure known as
#  SubjectPublicKeyInfo (see RFC 5280 to learn more about this
#  structure)
# ==================================================================
def generate_ephemeral_dh():
  # Generate ephemeral DH public-private key pair
  private_key = parameters.generate_private_key()
  public_key = private_key.public_key()

  # Get the bytes of the public key in preparation to be
  # sent to the peer.
  # use public_key.public_bytes()
  raw_dh_public_key = public_key.public_bytes(encoding=Encoding.DER, format=PublicFormat.SubjectPublicKeyInfo)
  return private_key, raw_dh_public_key

# ============================================================================
# This function derives a shared secret key between the server and the client
#     using Diffie-Hellmen.
#
# Inputs:
#     private_key: The DH private key of the server
#     peer_raw_dh_public_key: The DH public key of the client in raw bytes
#
# Returns:
#     Derived shared secret key
# ============================================================================
def generate_diffie_hellman_secret_key(private_key, peer_raw_dh_public_key):
    
    # Load the DER bytes into a public key object
    peer_public_key = load_der_public_key(peer_raw_dh_public_key)

    shared_key = private_key.exchange(peer_public_key)

    # From the generated shared key, we want to use a hash function to generate
    # a 32-byte secret key
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=None
    ).derive(shared_key)

    return derived_key

# ============================================================================
# This function encrypts plain text using a key.
#
# Inputs:
#     key: The derived diffie hellman key 
#     plaintext: The text to be encrypted 
#
# Returns:
#     The Initialization Vector and the encrypted message 
# ============================================================================
def encrypt_message(key, plaintext): 
    # generate random Initialization Vector (IV)
    iv = os.urandom(12)

    # create AES-GCM encryption object using the shared key
    aesgcm = AESGCM(key)

    # encrypt the plaintext
    ciphertext = aesgcm.encrypt(iv, plaintext, None)

    # return the iv and encrypted message 
    return iv, ciphertext

# ============================================================================
# This function decrypts ciphertext 
#
# Inputs:
#     key: The derived diffie hellman key 
#     iv: The initialization vector used to encrypt the plaintext
#     ciphertext: The text to be decrypted 
#
# Returns:
#     The original plaintext
# ============================================================================
def decrypt_message(key, iv, ciphertext):
    # create AES-GCM decryption object using the shared key 
    aesgcm = AESGCM(key)

    # decrypt the ciphertext
    plaintext = aesgcm.decrypt(iv, ciphertext, None)

    # return the original message 
    return plaintext

def sign_message(private_key, message_bytes: bytes) -> bytes:
    # Sign raw bytes using RSA-PSS with SHA-256 and PSS.MAX_LENGTH.
    signature = private_key.sign(
        message_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return signature

def verify_signature(public_key, signature_bytes: bytes, message_bytes: bytes) -> bool:
    # Verify an RSA-PSS signature. Returns True if valid, False if invalid/tampered.
    try:
        public_key.verify(
            signature_bytes,
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False

def send_message(connection, json_dict):
    # Serialize JSON dictionary to JSON string that is ready for transmission
    json_payload = json.dumps(json_dict)

    # Sockets expects bytes for transmission. But the message is JSON string. So,
    # Convert JSON string to bytes!
    message_bytes = json_payload.encode('utf-8')

    # We need to add the length of the message so the client knows the number of transmitted bytes
    message_length = struct.pack('!I', len(message_bytes))

    # Send the message length followed by the message itself
    connection.sendall(message_length+message_bytes)


def build_signed_dh_payload(rsa_private_key, raw_dh_public_key: bytes, key_name: str = "dh_public_key") -> dict:
    # Sign raw DER DH public key bytes with RSA-PSS and return a Base64-encoded JSON dict.
    signature = sign_message(rsa_private_key, raw_dh_public_key)
    return {
        key_name: base64.b64encode(raw_dh_public_key).decode("utf-8"),
        "dh_signature": base64.b64encode(signature).decode("utf-8"),
    }


def verify_and_extract_dh_key(peer_rsa_public_key, msg_dict: dict, key_name: str = "dh_public_key") -> bytes:
    # Verify the RSA-PSS signature on a received DH public key and return raw DER bytes.
    raw_dh_key = base64.b64decode(msg_dict[key_name])
    signature = base64.b64decode(msg_dict["dh_signature"])

    if not verify_signature(peer_rsa_public_key, signature, raw_dh_key):
        raise ValueError("DH public key signature verification failed!")

    return raw_dh_key

# Messages older than this many seconds are rejected
NONCE_MAX_AGE = 30


# Generates a unique nonce: "<timestamp>:<random hex>"
def generate_nonce() -> str:
    return f"{int(time.time())}:{secrets.token_hex(16)}"


# Returns the nonce if it is fresh and unused; otherwise returns an Exception
def check_nonce(received_nonce, used_nonce: set):
    try:
        timestamp_str, _ = received_nonce.split(":", 1)
        if abs(time.time() - int(timestamp_str)) > NONCE_MAX_AGE:
            return ValueError("nonce expired")
        if received_nonce in used_nonce:
            return ValueError("replay detected")
        return received_nonce
    except (AttributeError, ValueError):
        return ValueError("malformed nonce")

def send_secure_message(
    connection,
    aes_key: bytes,
    rsa_private_key,
    payload_dict: dict,
):
    # Encrypt payload_dict with AES-GCM, Base64-encode fields, sign with RSA-PSS, and send.
    plaintext_bytes = json.dumps(payload_dict).encode("utf-8")
    iv, ciphertext = encrypt_message(aes_key, plaintext_bytes)

    iv_b64 = base64.b64encode(iv).decode("utf-8")
    ct_b64 = base64.b64encode(ciphertext).decode("utf-8")

    # Sign canonical bytes of the encrypted envelope so IV and ciphertext cannot be tampered with
    envelope_to_sign = json.dumps(
        {"iv": iv_b64, "ciphertext": ct_b64},
        sort_keys=True,
    ).encode("utf-8")
    signature = sign_message(rsa_private_key, envelope_to_sign)

    secure_msg = {
        "iv": iv_b64,
        "ciphertext": ct_b64,
        "signature": base64.b64encode(signature).decode("utf-8"),
    }
    send_message(connection, secure_msg)


def receive_secure_message( connection, aes_key: bytes, peer_rsa_public_key, used_nonce: set,) -> dict:
    # Receive a secure JSON message, verify RSA-PSS signature, decrypt AES-GCM, and validate nonce.
    secure_msg = receive_message(connection)

    iv_b64 = secure_msg["iv"]
    ct_b64 = secure_msg["ciphertext"]
    sig_b64 = secure_msg["signature"]

    # 1. Verify signature first before decrypting
    envelope_to_verify = json.dumps(
        {"iv": iv_b64, "ciphertext": ct_b64},
        sort_keys=True,
    ).encode("utf-8")
    signature_bytes = base64.b64decode(sig_b64)

    if not verify_signature(peer_rsa_public_key, signature_bytes, envelope_to_verify):
        raise ValueError("Secure message signature verification failed!")

    # 2. Decode IV & ciphertext and decrypt with AES-GCM
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(ct_b64)
    plaintext_bytes = decrypt_message(aes_key, iv, ciphertext)

    payload_dict = json.loads(plaintext_bytes.decode("utf-8"))

    # 3. Validate nonce using check_nonce(recieved_nonce, used_nonce)
    recieved_nonce = payload_dict.get("nonce")
    check_result = check_nonce(recieved_nonce, used_nonce)

    if isinstance(check_result, Exception) or check_result != recieved_nonce:
        raise ValueError(f"Nonce check failed: {check_result}")

    # Record the accepted nonce since check_nonce does not update used_nonce itself
    used_nonce.add(recieved_nonce)

    return payload_dict

# ================================================================
# This is the main entry point of the server's operations
#
# Use the following function to send a message to the client:
#     connection.sendall()
#
# Use the following function to receive a message from the client:
#     connection.recv()
#
# ================================================================
def run_server():
    # Setup network socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(('127.0.0.1', 8080))
    server_socket.listen(1)
    print("Server is listening on port 8080 ... Press Ctrl+C to stop.")

    connection = None
    addr = None

    try:
        while True:
            # Check if server is ready to be read. Timeout is 1 second
            ready_for_reading, ready_for_writing, exceptional_condition = select.select([server_socket], [], [], 1.0)

            if server_socket in ready_for_reading:
                connection, addr = server_socket.accept()
                print(f"Connection accepted from {addr}")
                break

        # Your code is here

            # Generating RSA public-private key pair for the server
        server_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_public_key = server_private_key.public_key()

        # Get the public key bytes in DER encoding
        raw_public_key = server_public_key.public_bytes(encoding=Encoding.DER, format=PublicFormat.SubjectPublicKeyInfo)

        json_dict = {
         "server_public_key": base64.b64encode(raw_public_key).decode('utf-8')
        }

        send_message(connection, json_dict)
        # Receive client's RSA public key
        msg = receive_message(connection)

        client_rsa_public_key = load_der_public_key(
            base64.b64decode(msg["client_public_key"])
        )

        print("Successfully received client's RSA public key.")

        server_dh_private_key, server_raw_dh_public_key = generate_ephemeral_dh()
        signed_server_dh = build_signed_dh_payload(
            server_private_key,
            server_raw_dh_public_key,
            key_name="server_dh_public_key",
        )
        send_message(connection, signed_server_dh)

        client_dh_msg = receive_message(connection)
        client_raw_dh_public_key = verify_and_extract_dh_key(
            client_rsa_public_key,
            client_dh_msg,
            key_name="client_dh_public_key",
        )
        aes_key = generate_diffie_hellman_secret_key(
            server_dh_private_key,
            client_raw_dh_public_key,
        )
        used_nonce = set()
        print("Derived shared AES key via authenticated DH exchange.")

        while True:
            # Display the commands
            print("**** Main Menu ****")
            print("1. GET READING")
            print("2. SHUTDOWN")
            print("3. START SERVICE")
            print("4. Exit")

            # Get the controller's input
            choice = input("Select an option (1-4): ").strip()

            if choice == "1":                
                # Your code is here
                try:
                    request_payload = {
                        "command": "SEND DATA",
                        "nonce": generate_nonce(),  # Requires Person 3's generate_nonce()
                    }
                    send_secure_message(connection, aes_key, server_private_key, request_payload)

                    response_payload = receive_secure_message(
                        connection,
                        aes_key,
                        client_rsa_public_key,
                        used_nonce,
                    )
                    print("Meter response:", response_payload)
                except ValueError as err:
                    print("Rejected invalid/replayed response:", err)
                continue
            elif choice == "2":
                # Your code is here

                # I added the following line to avoid errors in this starter code. You can remove it.
                continue
            elif choice == "3":
                # Your code is here

                # I added the following line to avoid errors in this starter code. You can remove it.
                continue
            elif choice == "4":
                print("Exiting program.")
                break
            else:
                print("Invalid choice.")

    except KeyboardInterrupt:
        print("Server is shutting down")
    finally:
        if connection:
            connection.close()
        server_socket.close()
        print("Socket is closed")

if __name__ == "__main__":
    run_server()
