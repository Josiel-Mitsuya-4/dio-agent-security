import hashlib
import hmac
import sqlite3


def verificar_senha(senha_digitada: str, salt_hex: str, hash_esperado_hex: str) -> bool:
    """Valida a senha usando PBKDF2-HMAC-SHA256 com comparação em tempo constante."""
    salt = bytes.fromhex(salt_hex)
    hash_calculado = hashlib.pbkdf2_hmac(
        "sha256",
        senha_digitada.encode("utf-8"),
        salt,
        iterations=600_000,
    ).hex()
    return hmac.compare_digest(hash_calculado, hash_esperado_hex)


def fazer_login(usuario: str, senha: str) -> str:
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "Acesso Negado!"

    if not usuario.strip() or not senha:
        return "Acesso Negado!"

    conexao = sqlite3.connect("banco_de_dados.db")
    try:
        cursor = conexao.cursor()
        # Consulta parametrizada (?): impede que a entrada altere a estrutura do SQL
        cursor.execute(
            "SELECT salt, password_hash FROM usuarios WHERE username = ?",
            (usuario,),
        )
        resultado = cursor.fetchone()
    finally:
        conexao.close()

    if resultado:
        salt_hex, hash_esperado_hex = resultado
        if verificar_senha(senha, salt_hex, hash_esperado_hex):
            return "Acesso Permitido!"

    return "Acesso Negado!"