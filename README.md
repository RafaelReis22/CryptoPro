# CryptoPro Especialista: Plataforma de Criptografia em Java

![Java 17](https://img.shields.io/badge/Java-17-orange)
![Maven](https://img.shields.io/badge/Maven-3.x-blue)
![Security](https://img.shields.io/badge/Security-Especialista-red)

Plataforma unificada de criptografia em Java, totalmente localizada em Português (PT-BR) e seguindo padrões de arquitetura corporativa.

## 🛡️ Arquitetura de Segurança por Domínio

O projeto está organizado no namespace `br.com.crypto.pro`, garantindo coesão e integridade:

### 1. Encriptação Simétrica (`EncriptacaoSimetrica`)
Implementação de **AES-256-CBC**.
- **Chave de 256 bits**: O mais alto padrão comercial disponível.
- **Vetor de Inicialização (IV)**: Entropia e unicidade para cada operação de cifragem.

### 2. Encriptação Assimétrica (`EncriptacaoAssimetrica`)
Padrão **RSA-2048**.
- Utiliza par de chaves (Pública/Privada) para comunicação segura.

### 3. Hashing de Alta Segurança (`ServicoHash`)
Utiliza **PBKDF2WithHmacSHA256** para senhas.
- **Sal Aleatório (Salt)**: Proteção definitiva contra Rainbow Tables.
- **Fator de Custo**: 310.000 iterações (recomendação OWASP 2024).

### 4. Assinatura Digital (`AssinaturaDigital`)
Uso de **SHA256withRSA** para garantir integridade e não-repúdio.

### 5. Gestão de Tokens (`ServicoToken`)
Emissão de **JWT (JSON Web Tokens)** utilizando a biblioteca **JJWT**.
- Suporte a Claims customizadas (cargo, projeto, etc).
- Validação de integridade e expiração.

---

## 🧪 Laboratório de Simulação (`SimulacaoSeguranca`)
Componente dedicado a testes e demonstração de vulnerabilidades:
- **Ataque de Dicionário**, **Força Bruta** e **Rainbow Table**.

---

## 🔬 Laboratório web

![Depurador de JWT do laboratório](docs/laboratorio-jwt.png)

Uma página para usar cada serviço do CryptoPro no navegador, no estilo do jwt.io:

| Aba | O que faz |
|---|---|
| **JWT** | Cola ou gera um token; mostra cabeçalho e payload decodificados e confere a assinatura com a chave informada. |
| **Cifrar** | AES-256-CBC (IV novo a cada vez) ou RSA-2048 com OAEP; cifra e decifra de volta. |
| **Hash de senha** | Compara SHA-256 puro com PBKDF2 + sal e confere uma tentativa de login. |
| **Assinatura** | Assina com a chave privada; ao editar a mensagem, a assinatura deixa de valer. |
| **Ataques** | Roda dicionário, força bruta de 4 dígitos e rainbow table contra um usuário de teste guardado com SHA-256 ou PBKDF2. |

```bash
mvn compile exec:java -Dexec.mainClass="br.com.crypto.pro.web.ServidorWeb"   # http://localhost:8080
```

O servidor é o `HttpServer` do próprio JDK, sem dependências novas. Toda a
criptografia roda no Java; a página só envia e mostra os dados. O par RSA fica
em memória e a chave privada nunca sai do servidor. Com PBKDF2 a força bruta
para numa amostra de 20 tentativas e projeta o tempo total.

<details><summary>Rotas da API (todas <code>POST</code> com JSON)</summary>

| Rota | Corpo |
|---|---|
| `/api/jwt/gerar` | `{"sub", "cargo", "segredo", "minutos"}` |
| `/api/jwt/inspecionar` | `{"token", "segredo"}` |
| `/api/aes/chave` · `/api/aes/cifrar` · `/api/aes/decifrar` | `{"texto", "chave"?}` · `{"cifrado", "chave", "iv"}` |
| `/api/rsa/chaves` · `/api/rsa/chave-publica` · `/api/rsa/cifrar` · `/api/rsa/decifrar` | `{"texto"}` · `{"cifrado"}` |
| `/api/hash` · `/api/hash/conferir` | `{"senha"}` · `{"senha", "sal", "hash"}` |
| `/api/assinatura/assinar` · `/api/assinatura/verificar` | `{"mensagem"}` · `{"mensagem", "assinatura"}` |
| `/api/ataques` | `{"senha", "armazenamento": "sha256" \| "pbkdf2"}` |

Erros voltam como `{"erro": "..."}` com status 400, 404, 405 ou 413.
</details>

![Laboratório de ataques com PBKDF2](docs/laboratorio-ataques.png)

---

## 🚀 Guia de Início Rápido

### Compilação
```bash
mvn clean compile
```

### Executar Demonstração (Tokens JWT)
```bash
mvn exec:java -Dexec.mainClass="br.com.crypto.pro.identidade.ServicoToken"
```

---

> [!IMPORTANT]
> **Padrões Técnicos**: Este projeto utiliza estritamente o **JCA (Java Cryptography Architecture)**. Todo o código foi escrito seguindo as melhores práticas de **Clean Code** e está 100% em Português.
