// Cryptotex — pagamentos ZPIX (PIX BRL, API v3)
//
// O que este módulo faz:
//  - Depósito (cash-in): POST /v3/pix/qrcode
//  - Saque (cash-out):   POST /v3/pix/withdraw
//  - Webhook V2:         POST /api/webhook/pix  (HMAC SHA256 do corpo cru, secret = client_secret)
//  - Painel do dono:     lista e resolve pagamentos pendentes à mão
//
// Regras de segurança:
//  - client_secret só existe no servidor (variável ZPIX_CLIENT_SECRET no Render). Nunca vai para o app.
//  - O saldo fica numa coleção própria ("wallets") e SÓ muda por transação atômica. Assim, uma tela
//    salvando o perfil ao mesmo tempo que o webhook credita não apaga o depósito.
//  - Webhook com assinatura errada é recusado. Sem assinatura (formato antigo da ZPIX) só credita depósito
//    pendente com o valor exato; estorno de saque sem assinatura fica para o dono. ZPIX_REQUIRE_SIGNATURE=true exige assinatura.
//  - Cada webhook é processado uma única vez (idempotência) e um depósito nunca é creditado duas vezes.

const crypto = require('crypto');

const ZPIX_BASE = (process.env.ZPIX_BASE_URL || 'https://zpix.app').replace(/\/$/, '');
const ZPIX_ID = (process.env.ZPIX_CLIENT_ID || '').trim();
const ZPIX_SECRET = (process.env.ZPIX_CLIENT_SECRET || '').trim();
const REQUIRE_SIGNATURE = process.env.ZPIX_REQUIRE_SIGNATURE === 'true';
const ZPIX_ON = !!(ZPIX_ID && ZPIX_SECRET);

const DEP_MIN = 5, DEP_MAX = 5000;
const SAQ_MIN = 50, SAQ_MAX = 5000; // saque mínimo de R$ 50 (regra de 18/12/2026)
const SAQ_AUTO_MAX = 50;                 // até R$ 50: saque sai na hora
const SAQ_HOLD_MS = 24 * 60 * 60 * 1000; // (antigo) prazo de espera; desde 18/12/2026 saques acima de R$ 50 só saem quando o dono libera
const MAX_TX_LIST = 200;             // quantas transações guardar no histórico de cada carteira
const SIG_TOLERANCE_S = 300;         // webhook com mais de 5 min de diferença é recusado
const CLAIM_STALE_MS = 5 * 60 * 1000; // processamento travado há mais de 5 min pode ser refeito

const money = (v) => Math.round(Number(v) * 100) / 100;
const fbKey = (s) => String(s || '').replace(/[.#$\[\]\/]/g, '_').slice(0, 200);
const now = () => Date.now();

/* ---------------- cliente HTTP da ZPIX ---------------- */

class ZpixError extends Error {
  constructor(message, { status = 0, code = '', retryable = false, uncertain = false } = {}) {
    super(message);
    this.status = status;       // HTTP status (0 = não chegou resposta)
    this.code = code;
    this.retryable = retryable; // vale tentar de novo
    this.uncertain = uncertain; // não dá pra saber se a ZPIX executou (timeout / queda de rede)
  }
}

async function zpixRequest(endpoint, fields, { timeoutMs = 20000 } = {}) {
  if (!ZPIX_ON) throw new ZpixError('Pagamentos não configurados no servidor', { status: 503, code: 'not_configured' });

  const body = new URLSearchParams();
  body.append('client_id', ZPIX_ID);
  body.append('client_secret', ZPIX_SECRET);
  for (const [k, v] of Object.entries(fields || {})) {
    if (v === undefined || v === null || v === '') continue;
    body.append(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let res, text = '';
  try {
    res = await fetch(ZPIX_BASE + endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body,
      signal: ctrl.signal,
    });
    text = await res.text();
  } catch (e) {
    const timeout = e && e.name === 'AbortError';
    throw new ZpixError(timeout ? 'A ZPIX demorou demais para responder' : 'Falha de conexão com a ZPIX',
      { status: 0, code: timeout ? 'timeout' : 'network', retryable: true, uncertain: true });
  } finally {
    clearTimeout(timer);
  }

  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { raw: text.slice(0, 300) }; }
  if (Array.isArray(data)) data = data[0] || {}; // o saque às vezes responde [ { statusCode, message } ]

  // Formatos de erro da ZPIX: { statusCode, message }  ou  { success: false, error: { code, message } }
  const statusCode = Number(data.statusCode) || 0;
  const failed = !res.ok || data.success === false || statusCode >= 400;
  if (failed) {
    const err = (data && typeof data.error === 'object' && data.error) || {};
    const msg = err.message || data.message || (typeof data.error === 'string' ? data.error : '') || ('Erro na ZPIX (HTTP ' + res.status + ')');
    const code = String(err.code || data.code || ('http_' + (statusCode || res.status)));
    const st = statusCode || res.status;
    console.error('[zpix] erro', endpoint, { http: res.status, code, msg: String(msg).slice(0, 200) });
    throw new ZpixError(String(msg), { status: st, code, retryable: st >= 500 || st === 429, uncertain: st >= 500 });
  }
  return data;
}

// A ZPIX às vezes devolve os dados na raiz e às vezes dentro de "data" / "qrCodeResponse".
function pick(obj, ...names) {
  const layers = [obj, obj && obj.data, obj && obj.qrCodeResponse, obj && obj.withdrawal, obj && obj.payload].filter((x) => x && typeof x === 'object');
  for (const name of names) for (const l of layers) if (l[name] !== undefined && l[name] !== null && l[name] !== '') return l[name];
  return undefined;
}

/* ---------------- assinatura do webhook ---------------- */

function safeEqualHex(a, b) {
  const A = Buffer.from(String(a), 'utf8'), B = Buffer.from(String(b), 'utf8');
  return A.length === B.length && crypto.timingSafeEqual(A, B);
}

// HMAC SHA256 do corpo CRU com o client_secret. Aceita hex ou base64, com ou sem "sha256=",
// e também a variante "timestamp.corpo" (usada por alguns gateways no Webhook V2).
function verifySignature(raw, sigHeader, tsHeader) {
  const sig = String(sigHeader || '').trim().replace(/^sha256=/i, '');
  if (!sig || !ZPIX_SECRET) return false;
  const msgs = [raw];
  if (tsHeader) msgs.push(Buffer.concat([Buffer.from(String(tsHeader) + '.'), raw]));
  for (const m of msgs) {
    const h = crypto.createHmac('sha256', ZPIX_SECRET).update(m);
    const digest = h.digest();
    if (safeEqualHex(digest.toString('hex'), sig.toLowerCase())) return true;
    if (safeEqualHex(digest.toString('base64'), sig)) return true;
  }
  return false;
}

/* ---------------- módulo ---------------- */

function register(app, { store, auth, adminAuth, isOwner, baseOf, isValidCPF, onlyDigits, referral }) {
  if (typeof store.update !== 'function') throw new Error('payments.js precisa de store.update (transação atômica)');

  if (!ZPIX_ON) console.warn('[zpix] ZPIX_CLIENT_ID / ZPIX_CLIENT_SECRET não configurados — depósitos e saques desligados');

  const emptyWallet = () => ({ saldo: 0, transactions: [] });
  const normWallet = (w) => {
    w = w && typeof w === 'object' ? w : emptyWallet();
    w.saldo = money(w.saldo || 0);
    w.transactions = Array.isArray(w.transactions) ? w.transactions.filter(Boolean)
      : (w.transactions && typeof w.transactions === 'object' ? Object.values(w.transactions).filter(Boolean) : []);
    return w;
  };

  // Lê a carteira (e migra a carteira antiga que ficava dentro do usuário, uma vez só).
  async function getWallet(user) {
    const r = await store.update('wallets', user.id, (cur) => {
      if (cur) return undefined; // já existe: não mexe
      return normWallet(user.wallet ? JSON.parse(JSON.stringify(user.wallet)) : emptyWallet());
    });
    return normWallet(r.value);
  }

  // Muda a carteira de forma atômica. fn(wallet) devolve { wallet, result } ou { abort: true, result }.
  async function changeWallet(userId, fn) {
    let result;
    const r = await store.update('wallets', userId, (cur) => {
      const w = normWallet(cur ? JSON.parse(JSON.stringify(cur)) : null);
      const out = fn(w) || {};
      result = out.result;
      if (out.abort) return undefined;
      w.saldo = money(w.saldo);
      if (w.transactions.length > MAX_TX_LIST) w.transactions = w.transactions.slice(0, MAX_TX_LIST);
      return w;
    });
    return { committed: r.committed, wallet: normWallet(r.value), result };
  }

  const indexTx = (zpixId, userId, txid) => zpixId ? store.set('zpixtx', fbKey(zpixId), { userId, txid, at: now() }) : null;

  async function findTx(zpixId) {
    if (!zpixId) return null;
    const idx = await store.get('zpixtx', fbKey(zpixId));
    if (idx && idx.userId) return idx;
    // Plano B (depósitos criados antes deste código): procura nas carteiras e nos usuários antigos.
    const wallets = await store.all('wallets');
    for (const uid of Object.keys(wallets)) {
      const t = normWallet(wallets[uid]).transactions.find((x) => x.zpix_txid === zpixId || x.external_id === zpixId || x.id === zpixId);
      if (t) return { userId: uid, txid: t.id };
    }
    const users = await store.all('users');
    for (const uid of Object.keys(users)) {
      const u = users[uid];
      const list = u && u.wallet && u.wallet.transactions;
      const arr = Array.isArray(list) ? list : (list ? Object.values(list) : []);
      const t = arr.find((x) => x && (x.zpix_txid === zpixId || x.id === zpixId));
      if (t) { await getWallet(u); return { userId: uid, txid: t.id }; }
    }
    return null;
  }

  // ---- operações de saldo (usadas pelo webhook e pelo painel do dono) ----

  // Cliente VIP: um depósito de R$ 5.000 ou mais vira VIP para sempre (retorno +10 pontos nas operações).
  const VIP_MIN = 5000;
  async function markVip(userId, valor) {
    if (!(money(valor) >= VIP_MIN)) return;
    try { await store.update('users', userId, (u) => { if (!u || u.vip) return undefined; u.vip = true; u.vipDesde = now(); return u; }); }
    catch (e) { console.error('[vip]', e); }
  }
  async function creditDeposit(userId, txid, paidAmount, source, strict) {
    let creditedValue = 0;
    const out = await changeWallet(userId, (w) => {
      const t = w.transactions.find((x) => x.id === txid);
      if (!t || t.tipo !== 'deposito') return { abort: true, result: 'not_found' };
      if (t.status === 'pago') return { abort: true, result: 'already_paid' };
      const expected = money(t.valor);
      const paid = Number(paidAmount) > 0 ? money(paidAmount) : expected;
      if (strict && Math.abs(paid - expected) >= 0.01) return { abort: true, result: 'amount_mismatch_manual' };
      if (Math.abs(paid - expected) >= 0.01) {
        console.warn('[zpix] valor pago diferente do pedido', { userId, txid, expected, paid });
        t.valor_pedido = expected;
        t.valor = paid; // credita o que realmente entrou
      }
      w.saldo += paid;
      // Depósito feito com bônus em andamento: é dinheiro do cliente, então entra na parte que é dele.
      if ((w.promoNeed || 0) > 0 && w.promoBase != null) w.promoBase = money(w.promoBase + paid);
      t.status = 'pago';
      t.pago_em = now();
      t.origem = source;
      creditedValue = paid;
      return { result: 'credited' };
    });
    if (out.result === 'credited' && out.committed) await markVip(userId, creditedValue);
    return out;
  }

  async function finishWithdraw(userId, txid, ok, source) {
    return changeWallet(userId, (w) => {
      const t = w.transactions.find((x) => x.id === txid);
      if (!t || t.tipo !== 'saque') return { abort: true, result: 'not_found' };
      if (t.status === 'pago' || t.status === 'falhou') return { abort: true, result: 'already_final' };
      if (ok) { t.status = 'pago'; t.pago_em = now(); }
      else { t.status = 'falhou'; t.falhou_em = now(); w.saldo += money(t.valor); } // devolve o dinheiro reservado
      t.origem = source;
      return { result: ok ? 'confirmed' : 'refunded' };
    });
  }

  /* ---------- rotas do app ---------- */

  app.get('/api/wallet', auth, async (req, res) => {
    try {
      const w = await getWallet(req.user);
      // Não mostra os códigos da ZPIX para o jogador (eles servem para conferir o aviso de pagamento).
      const txs = w.transactions.map(({ zpix_txid, external_id, ...t }) => t);
      const ativo = (w.promoNeed || 0) > 0, promo = ativo ? money(Math.min(w.promo || 0, w.saldo)) : 0;
      res.set('Cache-Control', 'no-store').json({ wallet: { saldo: w.saldo, transactions: txs, promo, promoFalta: money(w.promoNeed || 0) } });
    } catch (e) {
      console.error('[wallet]', e);
      res.status(500).json({ erro: 'Erro ao buscar carteira' });
    }
  });

  app.post('/api/deposit', auth, async (req, res) => {
    try {
      if (!ZPIX_ON) return res.status(503).json({ erro: 'Depósitos indisponíveis no momento' });
      const valor = money(String(req.body.valor || '').replace(',', '.'));
      if (!Number.isFinite(valor) || valor < DEP_MIN) return res.status(400).json({ erro: 'O valor mínimo para depósito é R$ 5,00' });
      if (valor > DEP_MAX) return res.status(400).json({ erro: 'O valor máximo por depósito é R$ 5.000,00' });
      const querBonus = req.body.bonus === true; // o cliente marcou "aceito os créditos de bônus" na tela de depósito
      if (!isValidCPF(req.user.cpf)) return res.status(400).json({ erro: 'Cadastre um CPF válido no perfil antes de depositar' });

      await getWallet(req.user); // garante a carteira migrada antes de criar a transação

      const urlnoty = baseOf(req) + '/api/webhook/pix';
      const zp = await zpixRequest('/v3/pix/qrcode', {
        nome: req.user.name,
        cpf: onlyDigits(req.user.cpf),
        valor: valor.toFixed(2),
        descricao: 'Deposito Cryptotex',
        urlnoty,
      });

      const zpixId = String(pick(zp, 'transactionId', 'transaction_id', 'id') || '');
      const externalId = String(pick(zp, 'external_id', 'externalId') || '');
      const copia = String(pick(zp, 'qrcode', 'pixQrCode', 'pixCopiaECola', 'copiaecola') || '');
      const img = String(pick(zp, 'qrCodeImage', 'base64', 'qrcode_base64') || '');
      if (!zpixId || !copia) {
        console.error('[zpix] resposta de QR Code incompleta', JSON.stringify(zp).slice(0, 500));
        return res.status(502).json({ erro: 'Não foi possível gerar o Pix. Tente novamente.' });
      }

      const txid = crypto.randomBytes(16).toString('hex');
      await changeWallet(req.user.id, (w) => {
        w.transactions.unshift({ id: txid, zpix_txid: zpixId, external_id: externalId, tipo: 'deposito', valor, status: 'pendente', data: now(), copiaecola: copia, bonus: querBonus, ...(querBonus ? { bonus_aceito_em: now() } : {}) });
        return {};
      });
      await indexTx(zpixId, req.user.id, txid);
      if (externalId) await indexTx(externalId, req.user.id, txid);
      console.log('[zpix] QR Code criado', { userId: req.user.id, txid, zpixId, valor, urlnoty });

      res.json({ sucesso: true, txid, qrcode: img, copiaecola: copia });
    } catch (e) {
      console.error('[deposit]', e.message);
      const st = e instanceof ZpixError && e.status >= 400 && e.status < 500 ? 400 : 502;
      res.status(st).json({ erro: 'Não foi possível gerar o Pix. Tente novamente.' });
    }
  });

  // Envia o Pix de um saque já reservado (usado na hora, para saques pequenos, e pelo agendador, para os maiores).
  async function sendWithdraw(userId, txid, d) {
    let zp;
    try {
      zp = await zpixRequest('/v3/pix/withdraw', {
        nome: d.nome, cpf: d.cpf, valor: money(d.valor).toFixed(2), chave_pix: d.chave,
        pix_key_type: 'cpf', descricao: 'Saque Cryptotex', urlnoty: d.urlnoty,
      });
    } catch (e) {
      if (e instanceof ZpixError && e.uncertain) {
        // Não dá pra saber se o Pix saiu: NÃO devolve o saldo sozinho. Fica para conferir no painel.
        await changeWallet(userId, (w) => {
          const t = w.transactions.find((x) => x.id === txid);
          if (t) { t.status = 'verificar'; t.erro = e.code; }
          return {};
        });
        console.error('[withdraw] resultado incerto, marcado para verificar', { userId, txid, code: e.code });
        return { uncertain: true };
      }
      // Recusado com certeza (dado inválido, sem saldo na conta da ZPIX etc.): devolve o valor.
      await finishWithdraw(userId, txid, false, 'recusado:' + (e.code || 'erro'));
      return { refused: true, message: e.message };
    }
    const zpixId = String(pick(zp, 'transactionId', 'transaction_id', 'id') || '');
    await changeWallet(userId, (w) => {
      const t = w.transactions.find((x) => x.id === txid);
      if (t) { t.zpix_txid = zpixId; if (t.status === 'processando') t.status = 'pendente'; }
      return {};
    });
    await indexTx(zpixId, userId, txid);
    console.log('[zpix] saque enviado', { userId, txid, zpixId, valor: d.valor });
    return { ok: true };
  }

  // Regra de saque: precisa ter feito pelo menos 1 depósito e movimentado (ganhando ou perdendo)
  // o valor total que depositou. Ex.: depositou R$ 100 → precisa ter operado R$ 100 no total.
  const paidDepTotal = (w) => money((w.transactions || []).filter((t) => t && t.tipo === 'deposito' && t.status === 'pago').reduce((a, t) => a + money(t.valor), 0));
  const saqStatus = (w) => {
    const deposito = paidDepTotal(w), mov = money(w.mov || 0);
    return { deposito, mov, falta: money(Math.max(0, deposito - mov)), ok: deposito > 0 && mov >= deposito };
  };
  app.get('/api/withdraw/status', auth, async (req, res) => {
    try { res.set('Cache-Control', 'no-store').json(saqStatus(await getWallet(req.user))); }
    catch (e) { res.status(500).json({ erro: 'Não foi possível verificar agora.' }); }
  });

  app.post('/api/withdraw', auth, async (req, res) => {
    let reserved = null;
    try {
      if (!ZPIX_ON) return res.status(503).json({ erro: 'Saques indisponíveis no momento' });
      const valor = money(String(req.body.valor || '').replace(',', '.'));
      const cpf = onlyDigits(req.body.cpf);
      const chave = onlyDigits(req.body.chave);
      const confirmar = req.body.confirmarPerda === true; // o cliente já viu o aviso e aceitou perder bônus + lucro

      if (!Number.isFinite(valor) || valor < SAQ_MIN) return res.status(400).json({ erro: 'O valor mínimo para saque é R$ 50,00' });
      if (valor > SAQ_MAX) return res.status(400).json({ erro: 'O valor máximo por saque é R$ 5.000,00' });
      if (!isValidCPF(cpf)) return res.status(400).json({ erro: 'CPF inválido' });
      if (chave !== cpf) return res.status(400).json({ erro: 'A chave Pix deve ser o seu CPF' });
      if (!req.user.cpf || cpf !== onlyDigits(req.user.cpf)) return res.status(400).json({ erro: 'O CPF informado não é o mesmo do cadastro' });

      const st = saqStatus(await getWallet(req.user));
      if (st.deposito <= 0) return res.status(403).json({ erro: 'Para ter acesso a essa área, faça seu primeiro depósito.', gate: 'deposito' });
      if (!st.ok) return res.status(403).json({ erro: 'Alerta de segurança: movimente o valor total do seu depósito antes de sacar. Falta movimentar R$ ' + st.falta.toFixed(2).replace('.', ',') + '.', gate: 'mov', ...st });
      const txid = crypto.randomBytes(16).toString('hex');
      const agendar = valor > SAQ_AUTO_MAX;
      const dados = { nome: req.user.name, cpf, chave, valor, urlnoty: baseOf(req) + '/api/webhook/pix' };

      // 1) Reserva o valor de forma atômica (ninguém consegue sacar o mesmo saldo duas vezes).
      //    Bônus com movimentação pendente: sacar agora cancela o bônus e o lucro feito desde que pegou o bônus;
      //    o dinheiro que ele depositou continua dele. Antes, o app mostra o valor exato e o cliente confirma.
      let fica = 0, perda = 0, falta = 0;
      const r = await changeWallet(req.user.id, (w) => {
        if (w.transactions.some((t) => t.tipo === 'saque' && ['processando', 'verificar', 'agendado'].includes(t.status)))
          return { abort: true, result: 'busy' };
        if (valor > w.saldo) return { abort: true, result: 'insufficient' };
        const ativo = (w.promoNeed || 0) > 0;
        falta = money(w.promoNeed || 0);
        fica = !ativo ? w.saldo : w.promoBase != null ? Math.min(w.saldo, money(w.promoBase)) : Math.max(0, w.saldo - Math.min(money(w.promo || 0), w.saldo));
        fica = money(Math.max(0, fica)); perda = money(w.saldo - fica);
        if (ativo && valor > fica) return { abort: true, result: 'keep' };
        if (ativo && !confirmar) return { abort: true, result: 'confirm' };
        if (ativo) {
          w.saldo = fica; w.promo = 0; w.promoNeed = 0; delete w.promoBase;
          w.transactions.unshift({ id: 'canc_' + txid.slice(0, 12), tipo: 'bonus_cancelado', valor: perda, status: 'pago', data: now(), desc: 'Bônus e lucro cancelados: saque pedido antes de completar a movimentação' });
        }
        w.saldo -= valor;
        const t = { id: txid, tipo: 'saque', valor, status: agendar ? 'agendado' : 'processando', data: now(), chave_pix: chave };
        if (agendar) { t.manual = true; t.envio = dados; } // acima de R$ 50: fica aguardando o dono liberar no painel
        w.transactions.unshift(t);
        return { result: 'ok' };
      });
      const brs = (v) => 'R$ ' + money(v).toFixed(2).replace('.', ',');
      if (r.result === 'busy') return res.status(409).json({ erro: 'Você já tem um saque em andamento. Aguarde ele terminar.' });
      if (r.result === 'keep') return res.status(400).json({ erro: 'Com o bônus em andamento, você pode sacar até ' + brs(fica) + ' (o dinheiro que você depositou). Ou movimente mais ' + brs(falta) + ' para liberar o saque de todo o saldo.' });
      if (r.result === 'confirm') return res.status(409).json({ gate: 'bonus', perda, fica, falta, erro: 'Você ainda não completou a movimentação do bônus. Se sacar agora, perde ' + brs(perda) + ' (bônus + lucro).' });
      if (r.result !== 'ok') return res.status(400).json({ erro: 'Saldo insuficiente' });
      reserved = txid;

      // 2a) Acima de R$ 50: fica agendado por 24 h (aparece no Painel do Dono).
      if (agendar) {
        const t = r.wallet.transactions.find((x) => x.id === txid);
        console.log('[zpix] saque agendado', { userId: req.user.id, txid, valor, libera_em: t && t.libera_em });
        return res.json({ sucesso: true, txid, agendado: true, libera_em: t && t.libera_em });
      }

      // 2b) Até R$ 50: pede o Pix para a ZPIX na hora.
      const out = await sendWithdraw(req.user.id, txid, dados);
      reserved = null;
      if (out.uncertain) return res.status(202).json({ sucesso: true, txid, aviso: 'Saque em análise. Se não cair, o valor volta para o seu saldo.' });
      if (out.refused) return res.status(400).json({ erro: 'Saque recusado: ' + out.message });
      res.json({ sucesso: true, txid });
    } catch (e) {
      console.error('[withdraw]', e);
      if (reserved) {
        await changeWallet(req.user.id, (w) => {
          const t = w.transactions.find((x) => x.id === reserved);
          if (t && t.status === 'processando') t.status = 'verificar';
          return {};
        }).catch(() => {});
      }
      res.status(500).json({ erro: 'Não foi possível processar o saque. Tente novamente.' });
    }
  });

  // Agendador: a cada minuto, envia os saques agendados que o dono LIBEROU no painel (nada sai sozinho por prazo).
  let saqBusy = false;
  async function releaseDue() {
    if (saqBusy || !ZPIX_ON || store.kind !== 'firebase') return;
    saqBusy = true;
    try {
      const wallets = await store.all('wallets');
      for (const userId of Object.keys(wallets || {})) {
        const due = normWallet(wallets[userId]).transactions.filter((t) => t.tipo === 'saque' && t.status === 'agendado' && t.liberado_por && t.libera_em <= now());
        for (const t0 of due) {
          let dados = null;
          // Trava atômica: só envia se continua agendado e vencido (se o dono bloqueou ou excluiu agora, não envia).
          const c = await changeWallet(userId, (w) => {
            const t = w.transactions.find((x) => x.id === t0.id);
            if (!t || t.status !== 'agendado' || !t.liberado_por || !(t.libera_em <= now()) || !t.envio) return { abort: true, result: 'skip' };
            t.status = 'processando'; t.liberado_em = now(); dados = t.envio;
            return { result: 'claimed' };
          });
          if (c.result !== 'claimed' || !dados) continue;
          try { await sendWithdraw(userId, t0.id, dados); }
          catch (e) {
            console.error('[withdraw:agendado]', t0.id, e.message);
            await changeWallet(userId, (w) => { const t = w.transactions.find((x) => x.id === t0.id); if (t && t.status === 'processando') t.status = 'verificar'; return {}; }).catch(() => {});
          }
        }
      }
    } catch (e) { console.error('[withdraw:agendador]', e.message); }
    finally { saqBusy = false; }
  }
  setInterval(releaseDue, 60 * 1000);
  setTimeout(releaseDue, 15 * 1000);

  /* ---------- webhook ---------- */

  app.get('/api/webhook/pix', (req, res) => res.json({ ok: true, message: 'Cryptotex webhook ZPIX ativo' }));

  app.post('/api/webhook/pix', async (req, res) => {
    const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.from(typeof req.body === 'string' ? req.body : '');
    const h = req.headers;
    const hookId = String(h['x-webhook-id'] || '');
    console.log('[webhook] recebido', { id: hookId, event: h['x-webhook-event'] || '', assinado: !!h['x-webhook-signature'], bytes: raw.length });
    console.log('[webhook] corpo:', raw.toString('utf8').slice(0, 800));

    // 1) Lê o conteúdo (JSON; se vier como formulário também funciona)
    let payload = {};
    const text = raw.toString('utf8');
    try { payload = JSON.parse(text); }
    catch (e) { payload = Object.fromEntries(new URLSearchParams(text)); }
    if (!payload || typeof payload !== 'object') payload = {};
    // Formato antigo (V1) às vezes vem dentro de "requestBody"
    if (payload.requestBody && typeof payload.requestBody === 'object') payload = Object.assign({}, payload.requestBody, payload);

    // 2) Assinatura
    const sig = h['x-webhook-signature'];
    const signed = !!sig;
    if (signed) {
      const ts = parseInt(h['x-webhook-timestamp'] || '0', 10);
      if (ts > 0) {
        const tsSec = ts > 1e12 ? Math.floor(ts / 1000) : ts; // aceita segundos ou milissegundos
        if (Math.abs(Math.floor(now() / 1000) - tsSec) > SIG_TOLERANCE_S) {
          console.error('[webhook] timestamp fora da janela', { ts });
          return res.status(401).json({ error: 'timestamp_expired' });
        }
      }
      if (!verifySignature(raw, sig, h['x-webhook-timestamp'])) {
        console.error('[webhook] assinatura inválida');
        return res.status(401).json({ error: 'invalid_signature' });
      }
    } else if (REQUIRE_SIGNATURE) {
      console.error('[webhook] sem assinatura — recusado (ZPIX_REQUIRE_SIGNATURE=true)');
      return res.status(401).json({ error: 'missing_signature' });
    }

    // Aviso de teste (sandbox) não mexe em saldo, a não ser que ZPIX_ACCEPT_SANDBOX=true.
    if (String(h['x-sandbox'] || '') === '1' && process.env.ZPIX_ACCEPT_SANDBOX !== 'true') {
      console.log('[webhook] sandbox — ignorado (não financeiro)');
      return res.status(200).json({ received: true, sandbox: true });
    }

    const zpixId = String(pick(payload, 'transaction_id', 'transactionId', 'idTransaction', 'id_transaction', 'txid') || '');
    const extId = String(pick(payload, 'external_id', 'externalId') || '');
    const amount = pick(payload, 'amount', 'valor', 'value');

    // Nome do evento: V2 manda "event"; o formato antigo manda status + type (ex.: PAID + DEPOSIT).
    let event = String(h['x-webhook-event'] || payload.event || (/^[a-z]+\.[a-z]+$/i.test(String(payload.type || '')) ? payload.type : '') || '').toLowerCase().trim();
    if (!event) {
      const st = String(pick(payload, 'status') || '').toUpperCase();
      const tp = String(pick(payload, 'type', 'transactionType', 'tipo') || '').toUpperCase();
      const isIn = /DEPOSIT|CASHIN|CASH_IN|RECEIVE/.test(tp);
      const isOut = /WITHDRAW|CASHOUT|CASH_OUT|PAYMENT|TRANSFER/.test(tp);
      const ok = /^(PAID|COMPLETED|CONFIRMED|APPROVED|SUCCESS)$/.test(st);
      const bad = /^(FAILED|ERROR|REJECTED|CANCELED|CANCELLED|REFUNDED)$/.test(st);
      if (isIn && ok) event = 'cashin.confirmed';
      else if (isOut && ok) event = 'cashout.confirmed';
      else if (isOut && bad) event = 'cashout.failed';
      else event = 'legacy:' + (tp || '?') + ':' + (st || '?');
    }

    if (!zpixId && !extId) {
      console.error('[webhook] sem id da transação', { event });
      return res.status(400).json({ error: 'bad_payload' });
    }

    // Aviso SEM assinatura (formato antigo da ZPIX): só aceita o que não dá prejuízo se for falsificado.
    //  - depósito: credita só se o id bater com um depósito pendente nosso E o valor for exatamente o pedido
    //  - saque falhou: NÃO devolve saldo sozinho (fica para o dono conferir no painel)
    if (!signed) {
      console.warn('[webhook] sem assinatura (formato antigo) — aplicando checagens extras', { event, zpixId, extId });
      if (event === 'cashout.failed') {
        console.warn('[webhook] saque falhou sem assinatura — resolva no Painel do Dono');
        return res.status(200).json({ received: true, manual: true });
      }
      if (!['cashin.confirmed', 'cashout.confirmed'].includes(event)) {
        return res.status(200).json({ received: true, ignored: event });
      }
    }

    // 3) Idempotência: "reserva" o processamento deste aviso. Se já foi feito, só confirma.
    const key = fbKey(hookId ? 'id:' + hookId : 'tx:' + (zpixId || extId) + ':' + event);
    const claim = await store.update('webhooks', key, (cur) => {
      if (cur && !(cur.status === 'processing' && now() - (cur.at || 0) > CLAIM_STALE_MS)) return undefined;
      return { status: 'processing', event, zpixId, at: now() };
    });
    if (!claim.committed) {
      console.log('[webhook] repetido, ignorando', key);
      return res.status(200).json({ received: true, duplicate: true });
    }

    try {
      const ref = (await findTx(zpixId)) || (await findTx(extId));
      if (!ref) {
        // Não marca como processado: deixa a ZPIX reenviar (pode ter chegado antes de salvarmos o QR).
        await store.del('webhooks', key);
        console.error('[webhook] transação não encontrada', { event, zpixId, extId });
        return res.status(404).json({ error: 'transaction_not_found' });
      }

      let result = 'ignored';
      if (event === 'cashin.confirmed') { result = (await creditDeposit(ref.userId, ref.txid, amount, signed ? 'webhook' : 'webhook-v1', !signed)).result; if (result === 'credited' && referral) { await referral.welcome(ref.userId, ref.txid); referral.onActivity(ref.userId); } }
      else if (event === 'cashout.confirmed') result = (await finishWithdraw(ref.userId, ref.txid, true, 'webhook')).result;
      else if (event === 'cashout.failed') result = (await finishWithdraw(ref.userId, ref.txid, false, 'webhook')).result;
      else console.warn('[webhook] evento não tratado:', event);

      if (result === 'not_found') {
        await store.del('webhooks', key); // deixa a ZPIX tentar de novo
        console.error('[webhook] transação indexada mas não achada na carteira', { event, userId: ref.userId, txid: ref.txid });
        return res.status(404).json({ error: 'transaction_not_found' });
      }
      await store.set('webhooks', key, { status: 'done', result, event, zpixId, userId: ref.userId, txid: ref.txid, at: now() });
      console.log('[webhook] processado', { event, result, userId: ref.userId, txid: ref.txid });
      return res.status(200).json({ received: true, result });
    } catch (e) {
      console.error('[webhook] erro ao processar', e);
      await store.del('webhooks', key).catch(() => {}); // libera para a ZPIX tentar de novo
      return res.status(500).json({ error: 'internal_error' });
    }
  });

  /* ---------- painel do dono: pagamentos pendentes ---------- */

  app.get('/api/admin/payments', adminAuth, async (req, res) => {
    try {
      const [wallets, users] = await Promise.all([store.all('wallets'), store.all('users')]);
      const out = [];
      for (const uid of Object.keys(wallets)) {
        const w = normWallet(wallets[uid]);
        const u = users[uid] || {};
        for (const t of w.transactions) {
          if (['pendente', 'processando', 'verificar', 'agendado'].includes(t.status)) {
            out.push({ userId: uid, name: u.name || '?', email: u.email || '', txid: t.id, zpix_txid: t.zpix_txid || '', tipo: t.tipo, valor: t.valor, status: t.status, data: t.data, libera_em: t.libera_em || 0, bloqueios: t.bloqueios || 0 });
          }
        }
      }
      out.sort((a, b) => (b.data || 0) - (a.data || 0));
      res.set('Cache-Control', 'no-store').json({ pagamentos: out.slice(0, 300), zpix: ZPIX_ON });
    } catch (e) {
      console.error('[admin/payments]', e);
      res.status(500).json({ erro: 'Erro ao listar pagamentos' });
    }
  });

  // Resolve à mão depois de conferir no painel da ZPIX.
  // acao: 'confirmar' (depósito: credita / saque: marca pago)  ou  'falhou' (depósito: cancela / saque: devolve o valor)
  app.post('/api/admin/payments/resolve', adminAuth, async (req, res) => {
    try {
      const userId = String(req.body.userId || ''), txid = String(req.body.txid || ''), acao = String(req.body.acao || '');
      if (isOwner && !isOwner(req.user)) return res.status(403).json({ erro: 'Só o dono pode resolver pagamentos' });
      if (!userId || !txid || !['confirmar', 'falhou', 'liberar', 'bloquear', 'excluir'].includes(acao)) return res.status(400).json({ erro: 'Dados inválidos' });
      const w = normWallet(await store.get('wallets', userId));
      const t = w.transactions.find((x) => x.id === txid);
      if (!t) return res.status(404).json({ erro: 'Transação não encontrada' });
      const quem = 'admin:' + (req.user.email || req.user.id);
      let r;
      if (t.tipo === 'saque' && t.status === 'agendado') {
        // Saque agendado: liberar agora, bloquear (+24 h a partir de agora) ou excluir (devolve o valor ao saldo do jogador).
        if (acao === 'excluir' || acao === 'falhou') r = await finishWithdraw(userId, txid, false, quem + ':excluido');
        else r = await changeWallet(userId, (ww) => {
          const x = ww.transactions.find((y) => y.id === txid);
          if (!x || x.status !== 'agendado') return { abort: true, result: 'not_scheduled' };
          if (acao === 'bloquear') return { abort: true, result: 'manual' }; // saque acima de R$ 50 já fica parado até o dono liberar
          if (acao === 'liberar') { x.libera_em = now(); x.liberado_por = quem; return { result: 'released' }; }
          return { abort: true, result: 'invalid_action' }; // "confirmar" não vale aqui: o Pix ainda não foi enviado
        });
        if (r.result === 'released') setTimeout(releaseDue, 500);
      } else if (['liberar', 'bloquear', 'excluir'].includes(acao)) {
        return res.status(400).json({ erro: 'Essa ação só vale para saques agendados.' });
      } else if (t.tipo === 'deposito') {
        if (acao === 'confirmar') { r = await creditDeposit(userId, txid, 0, quem); if (r.result === 'credited' && referral) { await referral.welcome(userId, txid); referral.onActivity(userId); } }
        else r = await changeWallet(userId, (ww) => {
          const x = ww.transactions.find((y) => y.id === txid);
          if (!x || x.status === 'pago') return { abort: true, result: 'already_paid' };
          x.status = 'cancelado'; x.origem = quem; return { result: 'cancelled' };
        });
      } else {
        r = await finishWithdraw(userId, txid, acao === 'confirmar', quem);
      }
      console.log('[admin] pagamento resolvido', { by: req.user.email, userId, txid, acao, result: r.result });
      res.json({ ok: true, result: r.result });
    } catch (e) {
      console.error('[admin/resolve]', e);
      res.status(500).json({ erro: 'Não deu pra resolver agora' });
    }
  });
}

module.exports = { register, verifySignature, zpixRequest, ZpixError };
