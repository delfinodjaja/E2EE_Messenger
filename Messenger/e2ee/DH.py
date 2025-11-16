import random

from sympy import randprime, primitive_root


class DH():

    def generate_private_key(self):
        return random.randint(10000, 100000)

    def generate_public_key(self):
        modulo = randprime(10000000, 20000000)
        base = primitive_root(modulo)

        return modulo, base

    def mod_exp(self, mySecret, base, modulo):
        key = pow(base,mySecret,modulo)
        return key
