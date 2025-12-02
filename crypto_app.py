from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from Crypto.Cipher import DES, DES3, AES as PyCryptoAES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import numpy as np
import base64
import hashlib

app = Flask(__name__)
app.secret_key = 'clave_secreta_utp_criptografia_2024'

# =====================================================
# CIFRADOS CLÁSICOS
# =====================================================

def cifrado_cesar(texto, clave, descifrar=False):
    """
    Cifrado César: Desplaza cada letra del alfabeto por un número fijo.
    """
    resultado = ""
    desplazamiento = -int(clave) if descifrar else int(clave)

    for char in texto:
        if char.isalpha():
            ascii_offset = 65 if char.isupper() else 97
            resultado += chr((ord(char) - ascii_offset + desplazamiento) % 26 + ascii_offset)
        else:
            resultado += char

    return resultado

def cifrado_vigenere(texto, clave, descifrar=False):
    """
    Cifrado Vigenère: Usa una palabra clave para cifrar el texto.
    """
    resultado = ""
    clave = clave.upper()
    clave_index = 0

    for char in texto:
        if char.isalpha():
            ascii_offset = 65 if char.isupper() else 97
            shift = ord(clave[clave_index % len(clave)]) - 65
            if descifrar:
                shift = -shift
            resultado += chr((ord(char) - ascii_offset + shift) % 26 + ascii_offset)
            clave_index += 1
        else:
            resultado += char

    return resultado

def cifrado_hill(texto, clave, descifrar=False):
    """
    Cifrado Hill: Usa álgebra lineal con matrices para cifrar.
    Clave debe ser 4 números separados por comas (matriz 2x2).
    """
    try:
        # Convertir clave en matriz 2x2
        numeros = [int(x.strip()) for x in clave.split(',')]
        if len(numeros) != 4:
            return "Error: La clave debe contener 4 números separados por comas"

        matriz_clave = np.array(numeros).reshape(2, 2)

        if descifrar:
            # Calcular matriz inversa módulo 26
            det = int(np.round(np.linalg.det(matriz_clave))) % 26
            if det == 0:
                return "Error: La matriz no tiene inversa"

            # Encontrar inverso modular del determinante
            det_inv = pow(det, -1, 26)
            matriz_inv = det_inv * np.round(det * np.linalg.inv(matriz_clave)).astype(int) % 26
            matriz_clave = matriz_inv.astype(int)

        # Procesar texto
        texto = texto.upper().replace(' ', '')
        if len(texto) % 2 != 0:
            texto += 'X'

        resultado = ""
        for i in range(0, len(texto), 2):
            if texto[i].isalpha() and texto[i+1].isalpha():
                vector = np.array([ord(texto[i]) - 65, ord(texto[i+1]) - 65])
                cifrado = np.dot(matriz_clave, vector) % 26
                resultado += chr(int(cifrado[0]) + 65) + chr(int(cifrado[1]) + 65)

        return resultado
    except Exception as e:
        return f"Error en cifrado Hill: {str(e)}"

# =====================================================
# CIFRADOS SIMÉTRICOS MODERNOS
# =====================================================

def cifrado_des(texto, clave, descifrar=False):
    """
    DES: Data Encryption Standard (56 bits)
    """
    try:
        # Ajustar clave a 8 bytes
        key = hashlib.md5(clave.encode()).digest()[:8]

        if descifrar:
            texto_bytes = base64.b64decode(texto)
            cipher = DES.new(key, DES.MODE_ECB)
            descifrado = unpad(cipher.decrypt(texto_bytes), DES.block_size)
            return descifrado.decode('utf-8')
        else:
            cipher = DES.new(key, DES.MODE_ECB)
            texto_bytes = pad(texto.encode('utf-8'), DES.block_size)
            cifrado = cipher.encrypt(texto_bytes)
            return base64.b64encode(cifrado).decode('utf-8')
    except Exception as e:
        return f"Error DES: {str(e)}"

def cifrado_3des(texto, clave, descifrar=False):
    """
    3DES: Triple DES (168 bits efectivos)
    """
    try:
        # Ajustar clave a 24 bytes
        key = hashlib.sha256(clave.encode()).digest()[:24]

        if descifrar:
            texto_bytes = base64.b64decode(texto)
            cipher = DES3.new(key, DES3.MODE_ECB)
            descifrado = unpad(cipher.decrypt(texto_bytes), DES3.block_size)
            return descifrado.decode('utf-8')
        else:
            cipher = DES3.new(key, DES3.MODE_ECB)
            texto_bytes = pad(texto.encode('utf-8'), DES3.block_size)
            cifrado = cipher.encrypt(texto_bytes)
            return base64.b64encode(cifrado).decode('utf-8')
    except Exception as e:
        return f"Error 3DES: {str(e)}"

def cifrado_aes(texto, clave, descifrar=False):
    """
    AES: Advanced Encryption Standard (128, 192 o 256 bits)
    """
    try:
        # Ajustar clave a 32 bytes (256 bits)
        key = hashlib.sha256(clave.encode()).digest()

        if descifrar:
            texto_bytes = base64.b64decode(texto)
            cipher = PyCryptoAES.new(key, PyCryptoAES.MODE_ECB)
            descifrado = unpad(cipher.decrypt(texto_bytes), PyCryptoAES.block_size)
            return descifrado.decode('utf-8')
        else:
            cipher = PyCryptoAES.new(key, PyCryptoAES.MODE_ECB)
            texto_bytes = pad(texto.encode('utf-8'), PyCryptoAES.block_size)
            cifrado = cipher.encrypt(texto_bytes)
            return base64.b64encode(cifrado).decode('utf-8')
    except Exception as e:
        return f"Error AES: {str(e)}"

# =====================================================
# CIFRADOS ASIMÉTRICOS
# =====================================================

# Almacenamiento temporal de claves
claves_rsa = {}

def cifrado_rsa(texto, clave, descifrar=False):
    """
    RSA: Cifrado de clave pública (2048 bits)
    """
    try:
        if descifrar:
            if 'private' not in claves_rsa:
                return "Error: Debe cifrar primero para generar las claves"

            texto_bytes = base64.b64decode(texto)
            descifrado = claves_rsa['private'].decrypt(
                texto_bytes,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            return descifrado.decode('utf-8')
        else:
            # Generar par de claves
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            public_key = private_key.public_key()

            claves_rsa['private'] = private_key
            claves_rsa['public'] = public_key

            # Cifrar
            cifrado = public_key.encrypt(
                texto.encode('utf-8'),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            return base64.b64encode(cifrado).decode('utf-8')
    except Exception as e:
        return f"Error RSA: {str(e)}"

# =====================================================
# RUTAS FLASK
# =====================================================

@app.route('/')
def login_page():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    nombre = request.form.get('nombre', '').strip()
    password = request.form.get('password', '').strip()

    if not nombre or not password:
        return redirect(url_for('login_page'))

    # Generar hash del nombre
    hash_esperado = hashlib.sha256(nombre.encode()).hexdigest()

    # Verificar que el password coincida con el hash
    if password == hash_esperado:
        session['authenticated'] = True
        session['user_name'] = nombre
        return redirect(url_for('index'))
    else:
        return redirect(url_for('login_page'))

@app.route('/sistema')
def index():
    if not session.get('authenticated'):
        return redirect(url_for('login_page'))
    return render_template('index.html', user_name=session.get('user_name', ''))

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login_page'))

@app.route('/cifrar', methods=['POST'])
def cifrar():
    if not session.get('authenticated'):
        return jsonify({'error': 'No autenticado'}), 401

    try:
        data = request.json
        texto = data.get('texto', '')
        clave = data.get('clave', '')
        metodo = data.get('metodo', '')

        resultado = ""

        # Cifrados Clásicos
        if metodo == 'cesar':
            resultado = cifrado_cesar(texto, clave)
        elif metodo == 'vigenere':
            resultado = cifrado_vigenere(texto, clave)
        elif metodo == 'hill':
            resultado = cifrado_hill(texto, clave)

        # Cifrados Simétricos
        elif metodo == 'des':
            resultado = cifrado_des(texto, clave)
        elif metodo == '3des':
            resultado = cifrado_3des(texto, clave)
        elif metodo == 'aes':
            resultado = cifrado_aes(texto, clave)

        # Cifrados Asimétricos
        elif metodo == 'rsa':
            resultado = cifrado_rsa(texto, clave)

        else:
            return jsonify({'error': 'Método no soportado'}), 400

        return jsonify({'resultado': resultado})

    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/descifrar', methods=['POST'])
def descifrar():
    if not session.get('authenticated'):
        return jsonify({'error': 'No autenticado'}), 401

    try:
        data = request.json
        texto = data.get('texto', '')
        clave = data.get('clave', '')
        metodo = data.get('metodo', '')

        resultado = ""

        # Cifrados Clásicos
        if metodo == 'cesar':
            resultado = cifrado_cesar(texto, clave, descifrar=True)
        elif metodo == 'vigenere':
            resultado = cifrado_vigenere(texto, clave, descifrar=True)
        elif metodo == 'hill':
            resultado = cifrado_hill(texto, clave, descifrar=True)

        # Cifrados Simétricos
        elif metodo == 'des':
            resultado = cifrado_des(texto, clave, descifrar=True)
        elif metodo == '3des':
            resultado = cifrado_3des(texto, clave, descifrar=True)
        elif metodo == 'aes':
            resultado = cifrado_aes(texto, clave, descifrar=True)

        # Cifrados Asimétricos
        elif metodo == 'rsa':
            resultado = cifrado_rsa(texto, clave, descifrar=True)

        else:
            return jsonify({'error': 'Método no soportado'}), 400

        return jsonify({'resultado': resultado})

    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)