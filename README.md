# NOIR Vault

> Cofre pessoal minimalista de senhas e textos privados — self-hosted em Docker, zero dependências externas, criptografia **AES-256-GCM** em disco e visual discreto em preto puro (`#000000`).

*Minimalist self-hosted password & secret note vault built on pure Node.js 22 built-ins (`node:crypto`, `node:http`, `node:fs`), designed for private home servers (Docker, ZimaOS, CasaOS, Tailscale).*

---

## Principais recursos

- **Simples e direto:** acesso único protegido por hash `scrypt` + sessão `HttpOnly`. Na primeira execução, o app abre automaticamente a tela de **Primeiro acesso** para criação do usuário e senha.
- **Criptografia real em repouso (`AES-256-GCM`):** nenhuma senha, usuário ou anotação fica salva em texto aberto no disco (`vault.enc` com IV aleatório de 12 bytes, tag de autenticação de 16 bytes e escrita atômica anti-corrupção).
- **Zero dependências (`0` pacotes npm) e zero chamadas externas:** roda 100% offline usando apenas módulos nativos do Node.js 22 (`node:22-alpine`), sem telemetria, sem CDNs externos e sem vazamento de domínios via favicons.
- **Múltiplas contas no mesmo site:** adicione quantos pares de `usuário + senha` quiser dentro de um único registro (ex.: *Principal*, *Trabalho*, *Secundária*), cada um com cópia em 1 clique e visualização individual.
- **Registros de Texto / `.txt`:** guarde códigos de recuperação, chaves SSH, tokens ou anotações livres criptografadas no mesmo cofre, com opção de ocultar o conteúdo por padrão e baixar em `.txt`.
- **Campos extras personalizados:** adicione PIN, CPF, 2FA/OTP, perguntas de segurança ou qualquer campo chave/valor com máscara opcional.
- **Importação e exportação `.csv` multi-navegador:**
  - Compatível com **Google Chrome, Edge, Brave, Opera, Mozilla Firefox, Safari (macOS/iOS) e Bitwarden** (incluindo CSVs separados por `;`).
  - Detecção inteligente de **duplicatas entre navegadores** pelo domínio raiz + usuário + senha antes de importar.
  - Exportação `.csv` limpa pronta para reimportar em navegadores (ignorando automaticamente notas `.txt`).
- **Organização e limpeza:**
  - Detector de **duplicatas verificadas** em 1 clique + revisão separada para conflitos de senha.
  - **Auto-organização por domínio** (sugere categorias automaticamente para itens sem tag).
  - Ordenação (*Recentes*, *A–Z*, *Z–A*, *Por tag*, *Mais antigos*), seleção múltipla em lote e gerenciador de backups criptografados integrado.

---

## Como rodar com Docker Compose

```bash
git clone https://github.com/Nadizin/noir-vault.git
cd noir-vault
docker compose up -d
```

Acesse no navegador:

```text
http://localhost:8790
```

No primeiro acesso, escolha seu **usuário** e **senha** na tela inicial. Os dados criptografados ficam persistidos na pasta `./data`.

---

## Instalação no ZimaOS / CasaOS

1. Copie os arquivos do projeto para `/DATA/AppData/noir-vault`.
2. Importe o arquivo [`zimaos-compose.yml`](./zimaos-compose.yml) na interface de **Custom Install (Docker Compose)** do ZimaOS/CasaOS.
3. Abra a porta `8790` e conclua o cadastro inicial no navegador.

### Variáveis de ambiente opcionais

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `PORT` | `3090` | Porta interna do servidor HTTP dentro do container |
| `DATA_DIR` | `/app/data` | Diretório persistente para `.vault.key`, `auth.json`, `vault.enc` e `backups/` |
| `TZ` | `America/Sao_Paulo` | Fuso horário usado nos registros e backups |
| `VAULT_USER` | *(vazio)* | Opcional: pré-inicializa o usuário apenas se `auth.json` ainda não existir |
| `VAULT_PASS` | *(vazio)* | Opcional: pré-inicializa a senha apenas se `auth.json` ainda não existir |

---

## Estrutura do projeto

```text
noir-vault/
├── Dockerfile             # Imagem leve baseada em node:22-alpine
├── docker-compose.yml     # Compose padrão para qualquer servidor Docker
├── zimaos-compose.yml     # Manifesto pronto para ZimaOS / CasaOS
├── package.json           # Metadados (zero dependências externas)
├── server.js              # Servidor HTTP, autenticação scrypt, API REST e backups
├── lib/
│   ├── crypto.js          # AES-256-GCM, geração de chave 256-bit e escrita atômica
│   └── csv.js             # Parser RFC 4180 e importação/exportação multi-navegador
└── public/
    ├── index.html         # Interface web (PT-BR)
    ├── styles.css         # Tema escuro minimalista (#000000)
    ├── app.js             # Lógica do cliente (zero frameworks externos)
    └── icon.svg           # Ícone vetorial do app
```

---

## Segurança e backups

- A chave mestra de 32 bytes (`.vault.key`) e o arquivo `vault.enc` são gerados automaticamente no primeiro uso dentro de `DATA_DIR` com permissão restrita (`0600`).
- **Importante:** para fazer backup completo fora do servidor, salve juntos os arquivos `data/.vault.key` e `data/vault.enc` (sem a `.vault.key`, não é possível descriptografar `vault.enc`), ou exporte suas senhas em `.csv` nas **Configurações**.

---

## Licença

Distribuído sob a licença [MIT](./LICENSE).
