#!/usr/bin/env python3
import sys
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def derivar_clave(contrasenya: bytes, salt: bytes): 
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, 10000)
    key_vi = kdf.derive(contrasenya)
    return key_vi[:16], key_vi[16:]

def preparar_accion(modo, clave, vi):
    cifrador = Cipher(algorithms.AES(clave), modes.CBC(vi))
    if modo == "-e":
        return cifrador.encryptor()
    else:
        return cifrador.decryptor()

def main():
    if len(sys.argv) != 3:
        sys.stderr.write(f"Uso: {sys.argv[0]} <-e|-d> <contraseña>\n")
        sys.exit(1)

    modo = sys.argv[1]
    contrasenya = sys.argv[2].encode('utf-8')

    if modo == "-e":
        salt = os.urandom(8)
        
        # Derivar clave 
        clave, vi = derivar_clave(contrasenya, salt)
        
        # Preparar cifrado 
        encryptor = preparar_accion(modo, clave, vi)
        
        # Rellenar los datos para que sean múltiplos del bloque 
        padder = padding.PKCS7(128).padder()
        data = sys.stdin.buffer.read()
        padded_data = padder.update(data) + padder.finalize()
        
        # Cifrar 
        texto_cifrado = encryptor.update(padded_data) + encryptor.finalize()
        
        sys.stdout.buffer.write(b"Salted__" + salt + texto_cifrado)

    elif modo == "-d":
        data = sys.stdin.buffer.read()
        
        if len(data) < 16 or data[:8] != b"Salted__":
            sys.stderr.write("Error: El formato no es compatible o falta el sazonado ('Salted__').\n")
            sys.exit(1)
            
        # Extraer salt 
        salt = data[8:16]
        texto_cifrado = data[16:]
        
        # Derivar la misma clave 
        clave, vi = derivar_clave(contrasenya, salt)
        
        # Preparar descifrado
        decryptor = preparar_accion(modo, clave, vi)
        
        # Descifrar 
        try:
            padded_data = decryptor.update(texto_cifrado) + decryptor.finalize()
        except Exception:
            sys.stderr.write("Error al descifrar. ¿Contraseña incorrecta o datos corruptos?\n")
            sys.exit(1)
            
        # Quitar el relleno 
        unpadder = padding.PKCS7(128).unpadder()
        try:
            plaintext = unpadder.update(padded_data) + unpadder.finalize()
            sys.stdout.buffer.write(plaintext)
        except Exception:
            sys.stderr.write("Error eliminando relleno. Probablemente la contraseña es incorrecta.\n")
            sys.exit(1)
            
    else:
        sys.stderr.write("Opción no válida. Usa -e para cifrar y -d para descifrar.\n")
        sys.exit(1)

if __name__ == "__main__":
    main()