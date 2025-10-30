from Cryptodome.Random import *
from Cryptodome.PublicKey import RSA
from Cryptodome.Hash import SHA256, HMAC
from Cryptodome.Signature import PKCS1_v1_5

import sys
from pathlib import Path
from datetime import datetime, timedelta
import socket
import json
import random

def sender():

    create_keys()

    while True:
        print()
        print("Choose a test option:")
        print("1) HMAC - Send a message using HMAC")
        print("2) RSA - Send a message using RSA")
        print("3) Performance test")
        print("4) Collision test")
        print("9) Exit")

        option = input("=>")

        if (option == "1"):
            test_hmac()
        elif (option == "2"):
            test_rsa()
        elif (option == "3"):
            performance_test()
        elif (option == "4"):
            collision_test()
        elif (option == "9"):
            print()
            print("Exiting...")
            sys.exit()
        else:
            print()
            print("Invalid option.")

    return

def test_hmac():
    sha_key_file_path = Path("keys/sha-key")

    if (not sha_key_file_path.exists()):
        print()
        print("Error: SHA key does not exist.")
        print("Attempting to create a new key...")

        create_keys() # Create if not exists
        sha_key_file_path = Path("keys/sha-key")

    sha_key = ""

    with open(sha_key_file_path, "rb") as file:
        sha_key = file.read()

    print()
    print("Enter a message to send to Bob.")

    message = input("=>")

    # Encrypt

    print()
    print("Hashing message...")

    hmac = HMAC.new(sha_key, message.encode(), SHA256)
    hash = hmac.digest()

    print()
    print("1) Send: send without an attacker")
    print("2) Intercept: alter the message like an attacker")

    option = input("=>")

    if (option != "1"):
        print()
        print("Enter a new message to replace the authentic one.")

        message = input("=>")

    data = json.dumps({
        "message": message,
        "hash": hash.hex(),
        "hash-method": "hmac"
    }).encode()

    SOCKET.sendto(data, (ADDRESS, PORT)) # Send the data

    print("The message has been sent to Bob.")

# Send a message to Bob using RSA-2048
def test_rsa():
    # Get public and private keys

    rsa_2048_private_file_path = Path("keys/rsa-2048-private")
    rsa_2048_public_file_path = Path("keys/rsa-2048-public")

    if (not rsa_2048_private_file_path.exists() or not rsa_2048_public_file_path.exists()):
        print()
        print("Error: RSA-2048 bit key pair does not exist.")
        print("Attempting to create a new key pair...")

        create_keys() # Create if not exists
        rsa_2048_private_file_path = Path("keys/rsa-2048-private")
        rsa_2048_public_file_path = Path("keys/rsa-2048-public")

    rsa_2048_private = b""

    with open(rsa_2048_private_file_path, "rb") as file:
        rsa_2048_private = file.read()

    # Get message from user input

    print()
    print("Enter a message to send to Bob.")

    message = input("=>")

    # Encryption with private key

    print()
    print("Encrypting message...")

    signer = PKCS1_v1_5.new(RSA.import_key(rsa_2048_private))
    signature = signer.sign(SHA256.new(message.encode()))

    print("Sending encrypted message...")

    print()
    print("1) Send: send without an attacker")
    print("2) Intercept: alter the message like an attacker")

    option = input("=>")

    if (option != "1"):
        print()
        print("Enter a new message to replace the authentic one.")

        message = input("=>")

    # Convert dictionary to JSON object so it can be serialized/converted to bytes
    data = json.dumps({
        "message": message,
        "hash": signature.hex(),
        "hash-method": "rsa"
    }).encode()

    SOCKET.sendto(data, (ADDRESS, PORT)) # Send the data

    print("The message has been sent to Bob.")

def performance_test():
    print()
    print("Input the message to use for the test.")
    message = input("=>")
    message = message.encode()

    hmac_total_time = 0
    hmac_average = 0
    hmac_key = get_random_bytes(16)

    print()
    print("Running HMAC performance test now...")

    for i in range(100):
        time_before = datetime.now()
        HMAC.new(hmac_key, message, SHA256).digest()
        time_after = datetime.now()

        time_diff = (time_after - time_before) / timedelta(microseconds=1)
        hmac_total_time += time_diff
    
    hmac_average = hmac_total_time / 100

    print("Done.")

    rsa_generation_total_time = 0
    rsa_verification_total_time = 0
    rsa_generation_average = 0
    rsa_verification_average = 0

    privatekey = RSA.generate(2048)
    publickey = privatekey.public_key()
    hash = SHA256.new(message)

    print()
    print("Running RSA performance test now...")

    for i in range(100):
        generate_time_before = datetime.now()
        signature = PKCS1_v1_5.new(privatekey).sign(hash)
        generate_time_after = datetime.now()

        verify_time_before = datetime.now()
        PKCS1_v1_5.new(publickey).verify(hash, signature)
        verify_time_after = datetime.now()

        generate_time_diff = (generate_time_after - generate_time_before) / timedelta(microseconds=1)
        rsa_generation_total_time += generate_time_diff

        verify_time_diff = (verify_time_after - verify_time_before) / timedelta(microseconds=1)
        rsa_verification_total_time += verify_time_diff

    rsa_generation_average = rsa_generation_total_time / 100
    rsa_verification_average = rsa_verification_total_time / 100

    print()
    print("Done")

    print()
    print("HMAC generation average time: " + str(hmac_average / 1000) + " ms")
    print("RSA generation average time: " + str(rsa_generation_average / 1000) + " ms")
    print("RSA verification average time: " + str(rsa_verification_average / 1000) + " ms")

def collision_test():

    stored_hashes = {}
    total_tries = 0
    average_tries = 0

    print()
    print("Running collision test...")

    for i in range(20):
        tries = 0
        while(True):
            message = get_random_bytes(random.randint(1, 256))
            hash = SHA256.new(message).digest()[0]
            tries += 1
            total_tries += 1

            if (hash in stored_hashes):
                if (i != 0): break

                print()
                print("Found a match!")
                print("First message:")
                print("----------------------------------------------")
                print(bytes(stored_hashes[hash]).decode(errors="ignore"))
                print("----------------------------------------------")
                print("First message hash value:")
                print("----------------------------------------------")
                print(SHA256.new(stored_hashes[hash]).hexdigest())
                print("----------------------------------------------")
                print()
                print("Second message:")
                print("----------------------------------------------")
                print(message.decode(errors="ignore"))
                print("----------------------------------------------")
                print("Second message hash value:")
                print("----------------------------------------------")
                print(SHA256.new(message).hexdigest())
                print("----------------------------------------------")
                print()
                print("Number of tries: " + str(tries))

                break

            stored_hashes[hash] = message

    average_tries = total_tries / 20

    print()
    print("Average number of tries: " + str(average_tries))
    






def receiver():
    SOCKET.bind((ADDRESS, PORT))

    print()
    print("Listening to " + ADDRESS + ":" + str(PORT))

    while True:
        buffer_size = 4096
        data, address = SOCKET.recvfrom(buffer_size)

        # Turn byte data back into JSON object
        json_data = json.loads(data.decode())

        message = str(json_data["message"])
        hash = bytes.fromhex(json_data["hash"])
        hash_method = str(json_data["hash-method"])

        print()
        print("Received message:")
        print(message)

        if (hash_method == "hmac"):
            sha_key_file_path = Path("keys/sha-key")
            sha_key = ""

            with open(sha_key_file_path, "rb") as file:
                sha_key = file.read()

            hmac = HMAC.new(sha_key, message.encode(), SHA256)
            try:
                hmac.verify(hash)
                print()
                print("The message is authentic.")
            except: 
                print()
                print("The message is not authentic.")
        elif (hash_method == "rsa"):
            rsa_2048_public_file_path = Path("keys/rsa-2048-public")
            rsa_2048_public = b""

            with open(rsa_2048_public_file_path, "rb") as file:
                rsa_2048_public = file.read()
            
            verifier = PKCS1_v1_5.new(RSA.import_key(rsa_2048_public))
            isAuthentic = verifier.verify(SHA256.new(message.encode()), hash)

            if (isAuthentic):
                print()
                print("The message is authentic.")
            else: 
                print()
                print("The message is not authentic.")

    return

def create_keys():

    # Check for and create 16 byte SHA key

    sha_key_file_path = Path("keys/sha-key")

    if (not sha_key_file_path.exists()):
        print()
        print("SHA key not found.")
        print("Creating random key...")

        sha_key = get_random_bytes(16)

        if (not sha_key_file_path.parent.exists()):
            sha_key_file_path.parent.mkdir(parents = True, exist_ok = True)

        with open(sha_key_file_path, "wb") as file:
            file.write(sha_key)

        print("Done.")

    # Check for and create RSA-2048 keypair

    rsa_2048_private_file_path = Path("keys/rsa-2048-private")
    rsa_2048_public_file_path = Path("keys/rsa-2048-public")

    if (not rsa_2048_private_file_path.exists() or not rsa_2048_public_file_path.exists()):
        print()
        print("RSA-2048 key pair not found.")
        print("Creating random RSA-2048 key pair...")

        rsa_2048_key = RSA.generate(2048)
        rsa_2048_private = rsa_2048_key.export_key("DER")
        rsa_2048_public = rsa_2048_key.public_key().export_key("DER")

        with open(rsa_2048_private_file_path, "wb") as file:
            file.write(rsa_2048_private)

        with open(rsa_2048_public_file_path, "wb") as file:
            file.write(rsa_2048_public)
        
        print("Done.")


ADDRESS = "127.0.0.1"
PORT = 5200
SOCKET = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

print("=" * 30)
print(f"{'Authenticated Communication':^30}")
print(f"{'Brandon Key':^30}")
print("=" * 30)

print()
print("Do you want to be the sender (Alice) or the reciever (Bob)?")
print("1) Sender (Alice)")
print("2) Receiver (Bob)")

role = input("=>")

if (role == "1"):
    print("You chose Sender (Alice).")
    sender()
else:
    print("You chose Receiver (Bob).")
    receiver()

SOCKET.close()
