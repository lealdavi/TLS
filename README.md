# Serviço Cliente-Servidor com TLS 1.3 e Autenticação Mútua (mTLS)

## Integrantes do Grupo
- Davi Leal de Sousa Siqueira
- Gabriel Matheus de Souza

## Ambiente e Dependências
- **Linguagem:** Python 3.8+ (testado em Python 3.15)
- **Bibliotecas:** Apenas biblioteca padrão do Python (`ssl`, `socket`, `threading`, `argparse`, `logging`, `subprocess`, `glob`, `pathlib`, `os`, `tempfile`) — nenhuma dependência externa via `pip`.
- **Ferramenta de sistema:** Binário `openssl` (OpenSSL >= 1.1.1 com suporte a TLS 1.3) disponível no `PATH` para geração dos certificados e leitura de keystores `.pfx`/`.p12`.

## Descrição do Serviço
Aplicação cliente-servidor multiusuário que estabelece comunicação segura estritamente sobre **TLS 1.3** com **autenticação mútua (mTLS)** obrigatória (`ssl.CERT_REQUIRED`):
- **Servidor (`src/server.py`):** Escuta em `0.0.0.0:8443` (acessível pelo IP da rede local), aceita credenciais em PEM (`certs/server/server.crt` + `server.key`) ou keystore PKCS#12 (`--pfx` + `--senha`), carrega dinamicamente CAs adicionais de `certs/ca/extra/`, realiza o handshake TLS em threads dedicadas por cliente e exibe logs de inicialização (versão OpenSSL e cifras suportadas) e de cada conexão (CN do cliente, CA emissora e algoritmo negociado). Responde mensagens de texto puro em modo *Echo* e requisições HTTP (`GET`, `POST`, `HEAD`). A conexão é encerrada pelo cliente, ou pelo servidor em caso de erro ou *timeout* de inatividade (30s).
- **Cliente (`src/client.py`):** Conecta ao servidor via TLS 1.3 exigindo validação da assinatura e da cadeia de certificação (`CERT_REQUIRED`), envia o certificado do cliente (via `--cert`/`--key` ou `--pfx`/`--senha`), transmite a mensagem e encerra a conexão após receber a resposta. Para compatibilidade tanto com certificados modernos quanto com certificados de teste sem extensão *Subject Alternative Name* (SAN), aplica validação híbrida pós-handshake (`validar_identidade_servidor`): verifica o SAN (DNS/IP) quando presente ou valida o *Common Name* (CN) contra `--servername` (ou `host`) quando não há SAN.

## Certificados e Senha do Keystore
- **CN da CA:** `Davi e Gabriel`
- **CN do Cliente:** `Davi`
- **Senha dos keystores gerados pelo grupo (`.p12`):** `intro-crypto2026`

## Como Executar

### 1. Gerar certificados e keystores do grupo (`.crt`, `.key`, `.p12`)
```bash
python3 src/gen_certs.py
```
Gera a CA em `certs/ca/`, os pares `.crt`/`.key`/`.p12` do servidor (incluindo o IP local detectado e `localhost` no SAN) e do cliente, além do bundle inicial `certs/ca/trusted_bundle.crt`.

### 2. Iniciar o servidor (Terminal 1)
```bash
python3 src/server.py
```

### 3. Conectar com o cliente (Terminal 2)
```bash
python3 src/client.py <IP_DO_SERVIDOR>
```

### 4. Testar múltiplas conexões simultâneas
```bash
python3 tests/test_concurrency.py <IP_DO_SERVIDOR>
```

### 5. Testes de rejeição (TLS 1.2 e mTLS sem certificado de cliente)
```bash
# Deve falhar por versão de protocolo (TLS 1.2 bloqueado):
openssl s_client -connect <IP_DO_SERVIDOR>:8443 -tls1_2 \
  -cert certs/client/client.crt -key certs/client/client.key -CAfile certs/ca/ca.crt

# Deve falhar por ausência de certificado do cliente (mTLS obrigatório):
openssl s_client -connect <IP_DO_SERVIDOR>:8443 -CAfile certs/ca/ca.crt
```

## Uso com Keystores `.pfx` e Certificados de Teste do AVA

Tanto o servidor quanto o cliente suportam carregar keystores `.pfx`/`.p12` diretamente via linha de comando (`--pfx` e `--senha`).

1. **Cadastrar a CA confiável:** Copie o certificado da CA externa (ex.: `CA.crt` do AVA) para `certs/ca/extra/` (aceita `.crt`, `.pem`, `.cer`, `.pfx` e `.p12`) e reinicie o servidor:
   ```bash
   cp ava/CA.crt certs/ca/extra/
   ```
2. **Subir o servidor com um `.pfx` de teste (ex.: `server3.pfx`, `CN=192.168.0.100`, sem SAN):**
   ```bash
   python3 src/server.py --pfx ava/server3.pfx --senha IntroCripto
   ```
3. **Conectar clientes `.pfx` informando `--servername` quando necessário:**
   ```bash
   # Cliente válido (User1) — conexão aceita:
   python3 src/client.py 127.0.0.1 --pfx ava/user1.pfx --senha IntroCripto --servername 192.168.0.100

   # Cliente inválido/expirado (User2) — rejeitado pelo servidor:
   python3 src/client.py 127.0.0.1 --pfx ava/user2.pfx --senha IntroCripto --servername 192.168.0.100

   # Identidade divergente — rejeitado pelo cliente antes de enviar dados:
   python3 src/client.py 127.0.0.1 --pfx ava/user1.pfx --senha IntroCripto --servername errado.local
   ```