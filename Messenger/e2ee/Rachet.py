import hashlib
import hmac

class Rachet():
    def kdf(self, key):
        salt = b'Backward-Propagation'
        prk = hmac.new(str(key).encode(), salt, hashlib.sha256).hexdigest()
        message_key = hmac.new(prk.encode(), salt, hashlib.sha256).hexdigest()

        return message_key