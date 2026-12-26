<a id="readme-top"></a>

[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![License][license-shield]][license-url]

<br />
<div align="center">
  <a href="https://github.com/Nadizin/noir-vault">
    <img src="public/icon.svg" alt="Logo NOIR Vault" width="80" height="80">
  </a>

  <h3 align="center">NOIR Vault</h3>

  <p align="center">
    Cofre self-hosted minimalista de senhas e textos privados com criptografia AES-256-GCM e tema preto puro.
    <br />
    <a href="https://github.com/Nadizin/noir-vault"><strong>Explorar repositório »</strong></a>
    <br />
    <br />
    <a href="https://github.com/Nadizin/noir-vault/issues/new?labels=bug">Reportar Bug</a>
    &middot;
    <a href="https://github.com/Nadizin/noir-vault/issues/new?labels=enhancement">Sugerir Melhoria</a>
  </p>
</div>

<details>
  <summary>Índice</summary>
  <ol>
    <li>
      <a href="#sobre-o-projeto">Sobre o Projeto</a>
      <ul>
        <li><a href="#feito-com">Feito Com</a></li>
      </ul>
    </li>
    <li>
      <a href="#comecando">Começando</a>
      <ul>
        <li><a href="#pre-requisitos">Pré-requisitos</a></li>
        <li><a href="#instalacao">Instalação</a></li>
      </ul>
    </li>
    <li><a href="#uso">Uso</a></li>
    <li><a href="#estrutura-do-projeto">Estrutura do Projeto</a></li>
    <li><a href="#licenca">Licença</a></li>
    <li><a href="#contato">Contato</a></li>
  </ol>
</details>

## Sobre o Projeto

<p align="center">
  <img src="public/screenshot.png" alt="NOIR Vault Desktop" width="72%" />
  &nbsp;
  <img src="public/screenshot-mobile.png" alt="NOIR Vault Mobile" width="23%" />
</p>

O **NOIR Vault** é um cofre pessoal self-hosted para senhas e anotações confidenciais, escrito apenas com módulos nativos do **Node.js 22** (`node:crypto`, `node:http`, `node:fs`), sem pacotes externos do npm e sem chamadas para fora da sua rede.

Principais recursos:
- **Criptografia em repouso (`AES-256-GCM`)**: salva tudo no arquivo `vault.enc` com IV aleatório de 12 bytes, tag de autenticação de 16 bytes e escrita atômica para evitar corrupção, além de proteger o login com hash `scrypt` e sessão `HttpOnly`.
- **Sem dependências externas**: funciona totalmente offline em `node:22-alpine`, sem telemetria, CDNs ou exposição de domínios por favicons.
- **Múltiplas contas e campos extras**: permite guardar vários pares de usuário e senha dentro do mesmo serviço, além de campos personalizados (PIN, 2FA/OTP, perguntas de segurança) e notas em texto puro com download em `.txt`.
- **Importação e exportação `.csv`**: lê exportações de Chrome, Edge, Brave, Opera, Firefox, Safari e Bitwarden (incluindo `;`), identifica duplicatas pelo domínio raiz antes de importar e gera `.csv` limpo na exportação.
- **Organização e backup**: inclui detector de duplicatas verificadas, organização automática por domínio, ações em lote e gerenciador de backups criptografados.

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

### Feito Com

* [![Node.js][node-shield]][node-url]
* [![JavaScript][js-shield]][js-url]
* [![Docker][docker-shield]][docker-url]

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

## Começando

### Pré-requisitos

- Docker e Docker Compose instalados.

### Instalação

1. Clone o repositório:
   ```bash
   git clone https://github.com/Nadizin/noir-vault.git
   cd noir-vault
   ```
2. Suba o container:
   ```bash
   docker compose up -d
   ```

Para **ZimaOS / CasaOS**, copie os arquivos para `/DATA/AppData/noir-vault` e importe o `zimaos-compose.yml` pela opção **Custom Install (Docker Compose)**.

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

## Uso

Acesse `http://localhost:8790` no navegador. No primeiro acesso, a interface exibe a tela de cadastro inicial para você definir usuário e senha mestra. Todos os dados criptografados ficam salvos na pasta `./data`.

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

## Estrutura do Projeto

```text
├── lib/                 # Módulos internos de criptografia (AES-256-GCM) e armazenamento
├── public/              # Interface web em tema preto puro (#000000), icon.svg, screenshot.png e screenshot-mobile.png
├── server.js            # Servidor HTTP nativo em Node.js 22
├── Dockerfile           # Container em node:22-alpine
├── docker-compose.yml   # Subida padrão na porta 8790
└── zimaos-compose.yml   # Manifesto para ZimaOS / CasaOS
```

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

## Licença

Distribuído sob a licença **MIT**. Veja [LICENSE](./LICENSE) para mais detalhes.

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

## Contato

Nadizin - [GitHub](https://github.com/Nadizin)

Link do Projeto: [https://github.com/Nadizin/noir-vault](https://github.com/Nadizin/noir-vault)

<p align="right">(<a href="#readme-top">voltar ao topo</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->
[stars-shield]: https://img.shields.io/github/stars/Nadizin/noir-vault.svg?style=for-the-badge
[stars-url]: https://github.com/Nadizin/noir-vault/stargazers
[issues-shield]: https://img.shields.io/github/issues/Nadizin/noir-vault.svg?style=for-the-badge
[issues-url]: https://github.com/Nadizin/noir-vault/issues
[license-shield]: https://img.shields.io/github/license/Nadizin/noir-vault.svg?style=for-the-badge
[license-url]: ./LICENSE
[node-shield]: https://img.shields.io/badge/Node.js%2022-339933?style=for-the-badge&logo=nodedotjs&logoColor=white
[node-url]: https://nodejs.org/
[js-shield]: https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black
[js-url]: https://developer.mozilla.org/docs/Web/JavaScript
[docker-shield]: https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white
[docker-url]: https://www.docker.com/
[product-screenshot]: public/screenshot.png
