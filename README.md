# Cryptotex — Trade • Invest • Win

Simulador de trader de criptomoedas **com saldo fictício** (sem depósito real, sem cobrança, sem saque). Serve pra treinar, se divertir e disputar o Ranking da Galera.

- `server.js` — servidor Node/Express: mostra o app, cuida das contas (login/cadastro com senha criptografada), salva o progresso e o ranking.
- `public/` — o app (index.html, imagens, ícones, manifest e `js/` com o gráfico TradingView Lightweight Charts, licença Apache-2.0).

Preços: ao vivo da Binance (dados públicos e grátis, sem chave), convertidos para real pelo par USDT/BRL. Se a Binance não responder, o app usa uma simulação de reserva.
- `render.yaml` — receita pro Render criar o serviço sozinho (Blueprint). Ele já cria a variável `SESSION_SECRET`.

Armazenamento: sem configurar nada, fica num arquivo que some quando o Render grátis reinicia (contas e ranking zeram).
Pra guardar de vez, use Firebase (igual ao RV Express): variável `FIREBASE_DATABASE_URL` + Secret File `firebase-service-account.json`.

Fale Conosco: no topo do `public/index.html`, preencha `FALE_CONOSCO_WHATSAPP` e/ou `FALE_CONOSCO_EMAIL`.
