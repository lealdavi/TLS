# Serviço Cliente-Servidor com TLS 1.3 e Autenticação Mútua (mTLS)

## Integrantes do Grupo
* Davi Leal de Sousa Siqueira
* Gabriel Matheus de Souza

## Ambiente e Dependências
* **Linguagem:** Python 3.8+ (testado em Python 3.15)
* **Bibliotecas:** Apenas biblioteca padrão do Python (`ssl`, `socket`, `threading`, `argparse`, `logging`, `subprocess`, `glob`, `pathlib`, `os`, `tempfile`) — nenhuma dependência externa via `pip`.
* **Ferramenta de sistema:** Binário `openssl` (OpenSSL >= 1.1.1 com suporte a TLS 1.3) disponível no `PATH` para geração dos certificados e leitura de keystores `.pfx`/`.p12`.

## Descrição do Serviço
Aplicação cliente-servidor multiusuário que estabelece comunicação segura estritamente sobre **TLS 1.3** com **autenticação mútua (mTLS)** obrigatória (`ssl.CERT_REQUIRED`):
* **Servidor (`server.py`):** Escuta em `0.0.0.0:8443` (acessível pelo IP da rede local), realiza o handshake TLS em threads dedicadas por cliente e exibe logs de inicialização (versão OpenSSL e cifras suportadas) e de cada conexão (CN do cliente, CA emissora e algoritmo negociado). Responde mensagens de texto puro em modo *Echo* e requisições HTTP (`GET`, `POST`, `HEAD`) para compatibilidade com navegadores. A conexão é encerrada pelo cliente, ou pelo servidor em caso de erro ou *timeout* de inatividade (30s).
* **Cliente (`client.py`):** Conecta ao servidor via TLS 1.3 validando o hostname/IP contra o campo SAN do certificado do servidor, envia o certificado do cliente, transmite a mensagem e encerra a conexão após receber a resposta.

## Certificados e Senha do Keystore
* **CN da CA:** `Davi e Gabriel`
* **CN do Cliente:** `Davi`
* **Senha dos keystores (`.p12`):** `intro-crypto2026`

## Como Executar

### 1. Gerar certificados e keystores (`.crt`, `.key`, `.p12`)
```bash
python3 src/gen_certs.py