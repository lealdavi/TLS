"""
Servidor TLS 1.3 multiusuario com autenticacao mutua (mTLS).

"""

import glob
import logging
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import argparse
from pathlib import Path

CERTS = "certs"
EXTRA_CA_DIR = f"{CERTS}/ca/extra"  # basta copiar a CA adicional para esta pasta
HOST = "0.0.0.0"  # escuta em todas as interfaces (acessivel pelo IP da rede, nao so localhost)
PORT = 8443
TIMEOUT_SEGUNDOS = 30.0  # timeout de handshake e de inatividade da conexao
MAX_REQ_HTTP = 65536  # limite de bytes para o cabecalho HTTP (protecao basica)
METODOS_HTTP = (b"GET ", b"POST ", b"HEAD ")
SENHA_KEYSTORE = "intro-crypto2026"

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger("TLSServer")


def extrair_cn(campo_cert: tuple) -> str:
    """Extrai o commonName percorrendo todas as tuplas RDN do certificado."""
    atributos = dict(par for rdn in campo_cert for par in rdn)
    return atributos.get("commonName", "Desconhecido")


def _extrair_ca_pfx(caminho_pfx: str, senha: str) -> bytes:
    """Extrai os certificados de CA tentando a senha informada e a padrao do grupo."""
    ultimo_erro = None
    for s in dict.fromkeys((senha, SENHA_KEYSTORE)):
        for flag in (["-cacerts"], []):
            try:
                res = subprocess.run(
                    [
                        "openssl",
                        "pkcs12",
                        "-in",
                        caminho_pfx,
                        *flag,
                        "-nokeys",
                        "-passin",
                        f"pass:{s}",
                    ],
                    capture_output=True,
                    check=True,
                )
                if b"BEGIN CERTIFICATE" in res.stdout:
                    return res.stdout
            except subprocess.CalledProcessError as e:
                ultimo_erro = e
    raise ultimo_erro or ValueError(f"Nenhum certificado encontrado em {caminho_pfx}")


def _extrair_par_pfx(caminho_pfx: str, senha: str) -> tuple[str, str]:
    """Extrai (cert.pem, key.pem) de um .pfx/.p12 usando SOMENTE a senha informada."""
    fd_cert, cert_tmp = tempfile.mkstemp()
    fd_key, key_tmp = tempfile.mkstemp()
    os.close(fd_cert)
    os.close(fd_key)
    try:
        subprocess.run(
            [
                "openssl",
                "pkcs12",
                "-in",
                caminho_pfx,
                "-clcerts",
                "-nokeys",
                "-out",
                cert_tmp,
                "-passin",
                f"pass:{senha}",
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl",
                "pkcs12",
                "-in",
                caminho_pfx,
                "-nocerts",
                "-nodes",
                "-out",
                key_tmp,
                "-passin",
                f"pass:{senha}",
            ],
            check=True,
            capture_output=True,
        )
        return cert_tmp, key_tmp
    except subprocess.CalledProcessError as e:
        os.unlink(cert_tmp)
        os.unlink(key_tmp)
        raise e


def carregar_cas_confiaveis(ctx: ssl.SSLContext, senha: str = SENHA_KEYSTORE) -> None:
    """Carrega a CA do grupo e CAs extras (.crt, .pem, .cer, .pfx, .p12) de certs/ca/extra/."""
    Path(EXTRA_CA_DIR).mkdir(parents=True, exist_ok=True)
    ctx.load_verify_locations(cafile=f"{CERTS}/ca/trusted_bundle.crt")
    log.info("CA confiavel carregada: trusted_bundle.crt")

    extras = []
    for padrao in ("*.crt", "*.pem", "*.cer", "*.pfx", "*.p12"):
        extras += glob.glob(f"{EXTRA_CA_DIR}/{padrao}")

    for arquivo in sorted(extras):
        try:
            if arquivo.lower().endswith((".pfx", ".p12")):
                pem_bytes = _extrair_ca_pfx(arquivo, senha)
                with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
                    tmp.write(pem_bytes)
                    tmp_path = tmp.name
                try:
                    ctx.load_verify_locations(cafile=tmp_path)
                finally:
                    os.unlink(tmp_path)
            else:
                ctx.load_verify_locations(cafile=arquivo)
            log.info(f"CA adicional carregada: {arquivo}")
        except (ssl.SSLError, OSError, subprocess.CalledProcessError) as e:
            log.warning(f"Ignorando CA adicional invalida '{arquivo}': {e}")


def build_context(
    pfx: str | None = None, senha: str = SENHA_KEYSTORE
) -> ssl.SSLContext:
    """Configura o contexto TLS 1.3 com autenticacao mutua (mTLS) obrigatoria."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # restringe o protocolo estritamente ao TLS 1.3
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    if pfx:
        cert_tmp, key_tmp = _extrair_par_pfx(pfx, senha)
        try:
            ctx.load_cert_chain(certfile=cert_tmp, keyfile=key_tmp)
        finally:
            os.unlink(cert_tmp)
            os.unlink(key_tmp)
    else:
        ctx.load_cert_chain(
            certfile=f"{CERTS}/server/server.crt", keyfile=f"{CERTS}/server/server.key"
        )

    # lista de CAs confiaveis (CA do grupo + extras)
    carregar_cas_confiaveis(ctx, senha)

    # exige certificado valido do cliente durante o handshake (mTLS)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def argumentos() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Servidor TLS 1.3 (mTLS)")
    p.add_argument(
        "--senha",
        default="intro-crypto2026",
        help="senha dos keystores .pfx/.p12 em certs/ca/extra/",
    )
    p.add_argument(
        "--pfx", default=None, help="keystore .pfx/.p12 do servidor (opcional)"
    )
    return p.parse_args()


def log_startup(ctx: ssl.SSLContext) -> None:
    """Exibe na inicializacao a versao da biblioteca TLS e os algoritmos suportados."""
    log.info(f"Biblioteca TLS: {ssl.OPENSSL_VERSION}")
    log.info(f"Versao TLS configurada: {ctx.minimum_version.name}")
    cifras = ctx.get_ciphers()
    log.info(f"Algoritmos suportados pelo servidor ({len(cifras)}):")
    for c in cifras:
        log.info(f"  - {c['name']} ({c['protocol']})")


def log_connection(conn: ssl.SSLSocket, addr: tuple) -> None:
    """Exibe CN do cliente, CA emissora e algoritmo negociado nesta conexao."""
    cert = conn.getpeercert() or {}
    cn_cliente = extrair_cn(cert.get("subject", ()))
    cn_emissor = extrair_cn(cert.get("issuer", ()))
    cifra, protocolo, bits = conn.cipher()

    log.info(
        f"Cliente conectado ({addr[0]}:{addr[1]}) -> CN={cn_cliente} | CA Emissora={cn_emissor}"
    )
    log.info(f"  Algoritmo negociado: {cifra} | Protocolo: {protocolo} | Bits: {bits}")


def ler_requisicao(conn: ssl.SSLSocket) -> bytes:
    """Le uma requisicao. Para HTTP, continua lendo ate o fim do cabecalho (\\r\\n\\r\\n),
    pois o TCP pode fragmentar a requisicao em varios recv()."""
    data = conn.recv(4096)
    if data.startswith(METODOS_HTTP):
        while b"\r\n\r\n" not in data and len(data) < MAX_REQ_HTTP:
            parte = conn.recv(4096)
            if not parte:
                break
            data += parte
    return data


def montar_resposta(data: bytes) -> bytes:
    """Resposta HTTP para navegadores; eco simples para clientes CLI."""
    if data.startswith(METODOS_HTTP):
        corpo = "<h1>Servidor TLS 1.3 mTLS ativo!</h1>".encode()
        cabecalho = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(corpo)}\r\n"
            # o servidor NAO fecha a conexao: quem encerra e o cliente (ou timeout/erro)
            "Connection: keep-alive\r\n\r\n"
        ).encode()
        return cabecalho if data.startswith(b"HEAD ") else cabecalho + corpo
    texto = data.decode(errors="replace").strip()
    return f"Echo TLS 1.3: {texto}\n".encode()


def handle_client(ctx: ssl.SSLContext, raw_sock: socket.socket, addr: tuple) -> None:
    """Atende um cliente em thread dedicada, INCLUINDO o handshake TLS.
    Assim um cliente lento/mudo no handshake nao bloqueia o accept dos demais.
    Encerra apenas por fechamento do cliente, timeout ou erro."""
    conn = None
    try:
        # timeout tambem para o handshake (evita cliente que conecta e nao fala nada)
        raw_sock.settimeout(TIMEOUT_SEGUNDOS)

        # handshake TLS 1.3 + validacao do certificado do cliente (mTLS)
        conn = ctx.wrap_socket(raw_sock, server_side=True)
        log_connection(conn, addr)

        while True:
            data = ler_requisicao(conn)
            if not data:
                log.info(f"Cliente {addr[0]}:{addr[1]} encerrou a conexao.")
                break

            texto = data.decode(errors="replace").strip()
            log.info(
                f"Requisicao de {addr[0]}:{addr[1]}: {texto.splitlines()[0] if texto else ''}"
            )
            conn.sendall(montar_resposta(data))

    except socket.timeout:
        log.warning(
            f"Timeout ({TIMEOUT_SEGUNDOS}s) atingido para {addr[0]}:{addr[1]}. Encerrando conexao."
        )
    except ssl.SSLCertVerificationError as e:
        log.warning(
            f"Certificado de cliente REJEITADO ({addr[0]}:{addr[1]}): {e.verify_message}"
        )
    except ssl.SSLError as e:
        log.warning(
            f"Erro TLS com {addr[0]}:{addr[1]} (certificado ausente/invalido ou "
            f"versao incompativel): {e}"
        )
    except (ConnectionError, OSError) as e:
        log.warning(f"Conexao com {addr[0]}:{addr[1]} interrompida: {e}")
    except Exception as e:
        log.error(f"Erro inesperado com {addr[0]}:{addr[1]}: {e}")
    finally:
        (conn or raw_sock).close()


def main() -> None:
    args = argumentos()
    try:
        ctx = build_context(args.pfx, args.senha)
    except subprocess.CalledProcessError as e:
        pfx = args.pfx or f"{CERTS}/server/server.p12"
        print(
            f"[ERRO] Não foi possível abrir '{pfx}' com a senha fornecida.\n"
            f"       Verifique '--senha' (openssl retornou código {e.returncode})."
        )
        raise SystemExit(1)
    except (FileNotFoundError, ssl.SSLError) as e:
        print(f"[ERRO] Falha ao carregar certificado/CA do servidor: {e}")
        raise SystemExit(1)
    log_startup(ctx)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(50)
    log.info(f"Servidor escutando em {HOST}:{PORT} (aguardando conexoes mTLS)...")

    # O loop principal so aceita conexoes TCP; todo o resto roda na thread do cliente
    try:
        while True:
            raw_sock, addr = sock.accept()
            threading.Thread(
                target=handle_client, args=(ctx, raw_sock, addr), daemon=True
            ).start()
    except KeyboardInterrupt:
        log.info("Servidor encerrado (Ctrl+C).")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
