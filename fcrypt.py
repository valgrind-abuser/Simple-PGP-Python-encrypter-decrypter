import sys
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes


def main():
    mode = sys.argv[1]
    recipient_key = sys.argv[2]
    input_file = sys.argv[3]
    output_file = sys.argv[4]

    if mode == "--encrypt":
        encrypt_file(recipient_key, input_file, output_file)
    elif mode == "--decrypt":
        decrypt_file(recipient_key,input_file, output_file)
    else:
        print("Must use correct mode syntax:\n")
        sys.exit(-1)
if __name__ == "__main__":
    main()

# take in given key, input_file and output_file
def encrypt_file(recipient_key, input_file, output_file):
    with open(recipient_key, "rb") as key:  # read file in binary
        key_data = key.read()               # store what is read (binary)
        public_key = RSA.import_key(key_data)       # make public key using RSA

    #RSA cipher
    rsa_cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)   #PKCS1_OAEP is an asymmetric cipher based on RSA and OAEP
    # note can only encrypt messages slightly shorter than RSA modulus (few hundred bytes)
    session_key = get_random_bytes(32)  #256 bit

#Encrypt with RSA
    encrypted_session_key = rsa_cipher.encrypt(session_key)    # use rsa cipher made above to enrcypt sess key
    with open(input_file, "rb") as plain:    # read input file in binary and (assuming plaintext)
        plaintext = plain.read()

    aes_cipher = AES.new(session_key, AES.MODE_OPENPGP)         # make AES cipher with sess key and OPENPGP
    enc_header = aes_cipher.iv          # IV is encrypted plaintext
    # prefixed to the ciphertext to my knowledge from API documentation
    cipher_text, tag = aes_cipher.encrypt(plaintext)

    with open(output_file, "wb") as out:
        # write session key
        out.write(len(encrypted_session_key).to_bytes(2, 'big'))
        out.write(encrypted_session_key)
        # write encrypted openPGP header
        out.write(len(enc_header).to_bytes(2, 'big'))
        out.write(enc_header)
        # write rest of file
        out.write(cipher_text)

    print("encryption success!")

def decrypt_file(private_key, input_file, output_file):
    with open(private_key, "rb") as key:
        key_data = key.read()
        private_key = RSA.import_key(key_data)   # make private key

    rsa_cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    with open(input_file,"rb") as fileIN:
        key_len_bytes = fileIN.read(2)    # read first two bytes for len
        key_len = int.from_bytes(key_len_bytes, 'big')
        encrypted_sess_key = fileIN.read(key_len)

        # read AES header length
        header_len_bytes = fileIN.read(2)
        header_len = int.from_bytes(header_len_bytes, 'big')
        encrypted_header = fileIN.read(header_len)

        # remaining are cipher text
        cipher_text = fileIN.read()

    session_key = rsa_cipher.decrypt(encrypted_sess_key)           # decrypt RSA sess key
    aes_cipher = AES.new(session_key, AES.MODE_OPENPGP, iv=encrypted_header)
    plaintext = aes_cipher.decrypt(cipher_text)

    with open(output_file, "wb") as out:
        out.write(plaintext)        # write out plaintext
        print("decryption successful!")
