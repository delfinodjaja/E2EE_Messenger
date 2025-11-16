from Crypto.Cipher import AES
from Crypto import Random
import base64


class Translate():
    def __init__(self):
        self.bs = AES.block_size

    def encrypt(self, msg, key):
        print(f"[Translate.encrypt] Message: '{msg}', Key length: {len(key)}")

        raw = self._pad(msg)
        print(f"[Translate.encrypt] After padding: {raw} (length: {len(raw)})")

        iv = Random.new().read(AES.block_size)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        encrypted = cipher.encrypt(raw.encode())
        result = base64.b64encode(iv + encrypted)
        print(f"[Translate.encrypt] Final result length: {len(result)}")
        return result

    def decrypt(self, enc, key):
        print(f"[Translate.decrypt] Key length: {len(key)}")
        print(f"[Translate.decrypt] Enc input type: {type(enc)}, length: {len(enc)}")

        try:
            enc = base64.b64decode(enc)
            print(f"[Translate.decrypt] After b64decode length: {len(enc)}")

            iv = enc[:AES.block_size]
            ciphertext = enc[AES.block_size:]
            print(f"[Translate.decrypt] IV length: {len(iv)}, Ciphertext length: {len(ciphertext)}")

            cipher = AES.new(key, AES.MODE_CBC, iv)
            decrypted = cipher.decrypt(ciphertext)
            print(f"[Translate.decrypt] Decrypted bytes: {decrypted}")

            unpadded = self._unpad(decrypted)
            print(f"[Translate.decrypt] After unpadding: {unpadded}")

            result = unpadded.decode('utf-8')
            print(f"[Translate.decrypt] Final result: '{result}'")
            return result

        except Exception as e:
            print(f"[Translate.decrypt] ERROR: {e}")
            raise

    def _pad(self, s):
        # PKCS7 padding
        padding_length = self.bs - len(s) % self.bs
        padding = chr(padding_length) * padding_length
        result = s + padding
        print(f"[Translate._pad] '{s}' -> '{result}' (added {padding_length} padding chars)")
        return result

    @staticmethod
    def _unpad(s):
        try:
            # PKCS7 unpadding
            padding_length = ord(s[-1:])
            print(f"[Translate._unpad] Padding length: {padding_length}")

            # Validate padding
            if padding_length < 1 or padding_length > AES.block_size:
                raise ValueError("Invalid padding length")

            # Check that all padding bytes are correct
            for i in range(1, padding_length + 1):
                if s[-i] != chr(padding_length).encode('latin-1')[0]:
                    raise ValueError("Invalid padding bytes")

            result = s[:-padding_length]
            print(f"[Translate._unpad] Unpadded result: {result}")
            return result

        except Exception as e:
            print(f"[Translate._unpad] ERROR: {e}")
            # If unpadding fails, try to return as-is
            return s