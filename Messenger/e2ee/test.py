import DH,Rachet,Translate
from Messenger.TcpRelay import server



base, mod = DH.DH().generate_public_key()

alice_key = DH.DH().generate_private_key()

bob_key = DH.DH().generate_private_key()

print(base,mod)

print(alice_key,bob_key)
bob_shared = DH.DH().mod_exp(bob_key, base, mod)
alice_shared = DH.DH().mod_exp(alice_key, base, mod)

print(alice_shared,bob_shared)

bob_side = DH.DH().mod_exp(bob_key, alice_shared, mod)
alice_side = DH.DH().mod_exp(alice_key, bob_shared, mod)
print("bob key :",bob_side)
print("alice key :",alice_side)

bob_side= Rachet.Rachet().kdf(bob_side)
alice_side= Rachet.Rachet().kdf(alice_side)


print("bob key :",bob_side)
print("alice key :",alice_side)

print(Translate.Translate().encrrypt("hello world", bob_side))
print(Translate.Translate().decrypt(Translate.Translate().encrrypt("hello world", bob_side), bob_side))