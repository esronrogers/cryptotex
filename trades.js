// Cryptotex — operações com saldo e liquidação autoritativos no servidor.
// A carteira e as operações ficam no MESMO documento transacional usado pelo ZPIX.
const crypto = require('crypto');
const API = 'https://api.binance.com';
const VIP_BONUS = 10; // cliente VIP (depósito de R$ 5.000 ou mais): +10 pontos no retorno
const PAYOUTS = [85, 28, 25, 95, 38, 35];
const MIN_AMOUNT = 1;
const MAX_AMOUNT = 5000;
const DURATIONS = new Set([60, 300, 900]);
const money = (n) => Math.round(Number(n) * 100) / 100;
const key = (s) => String(s || '').replace(/[.#$\[\]\/]/g, '_').slice(0, 200);
const now = () => Date.now();
const id = () => crypto.randomBytes(16).toString('hex');
let exchangeInfoCache = { at: 0, symbols: new Set() };
let processing = false;
const HOSTS = [API, 'https://data-api.binance.vision'];
let goodHost = null; // lembra qual endereço da Binance respondeu, para não perder tempo com o que bloqueia

async function binance(path) {
  let lastError;
  const order = goodHost ? [goodHost, ...HOSTS.filter(h => h !== goodHost)] : HOSTS;
  for (const host of order) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 7000);
    try {
      const r = await fetch(host + path, { headers: { Accept: 'application/json' }, signal: ctrl.signal, cache: 'no-store' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      goodHost = host;
      return data;
    } catch (e) { lastError = e; }
    finally { clearTimeout(timer); }
  }
  throw new Error('Binance indisponível: ' + (lastError && lastError.message || 'sem resposta'));
}
// A lista de pares é grande: carrega uma vez e depois atualiza em segundo plano,
// sem fazer nenhuma entrada esperar por ela.
let exchangeInfoLoading = null;
function refreshExchangeInfo() {
  if (!exchangeInfoLoading) {
    exchangeInfoLoading = binance('/api/v3/exchangeInfo').then(data => {
      exchangeInfoCache = { at: now(), symbols: new Set((data.symbols || [])
        .filter(s => s.status === 'TRADING' && s.isSpotTradingAllowed !== false && s.quoteAsset === 'USDT')
        .map(s => s.symbol)) };
    }).finally(() => { exchangeInfoLoading = null; });
  }
  return exchangeInfoLoading;
}
async function allowedSymbol(asset) {
  if (!exchangeInfoCache.at) await refreshExchangeInfo();
  else if (now() - exchangeInfoCache.at > 10 * 60 * 1000) refreshExchangeInfo().catch(e => console.warn('[trades:exchangeInfo]', e.message));
  const symbol = String(asset || '').toUpperCase() + 'USDT';
  if (!/^[A-Z0-9]{2,20}USDT$/.test(symbol) || !exchangeInfoCache.symbols.has(symbol)) throw new Error('Este ativo não possui par USDT ativo na Binance.');
  return symbol;
}
async function ticker(symbol) {
  const d = await binance('/api/v3/ticker/price?symbol=' + encodeURIComponent(symbol));
  const p = Number(d.price);
  if (!Number.isFinite(p) || p <= 0) throw new Error('Cotação inválida recebida da Binance.');
  return p;
}
// Mesma regra de volatilidade do app (candles de 1 minuto da Binance):
// movimento forte em 5 ou 15 min → retorno 28% ou 25%; normal → 85%.
// Uma única chamada à Binance por operação (não pesa o servidor).
async function minuteCloses(symbol) {
  const rows = await binance('/api/v3/klines?symbol=' + encodeURIComponent(symbol) + '&interval=1m&limit=200');
  return Array.isArray(rows) ? rows.map(x => Number(x[4])).filter(v => Number.isFinite(v) && v > 0) : [];
}
function volatilityPayout(c, price) {
  const L = c.length;
  if (L < 17) return 85;
  const r = [];
  for (let i = Math.max(1, L - 90); i < L; i++) { const x = Math.log(c[i] / c[i - 1]); if (Number.isFinite(x)) r.push(x); }
  if (r.length < 10) return 85;
  const mu = r.reduce((s, x) => s + x, 0) / r.length;
  const sd = Math.sqrt(r.reduce((s, x) => s + (x - mu) ** 2, 0) / r.length);
  const v = Math.max(sd / Math.sqrt(60), 0.00002);
  const z5 = Math.abs(Math.log(price / c[L - 6])) / (v * Math.sqrt(300));
  const z15 = Math.abs(Math.log(price / c[L - 16])) / (v * Math.sqrt(900));
  const z = Math.max(z5, z15);
  return z >= 3.6 ? 25 : z >= 2.6 ? 28 : 85;
}
async function expiryClose(symbol, expiresAt) {
  // A expiração é alinhada ao segundo; usamos o fechamento do candle Binance de 1 segundo.
  const start = Math.floor(expiresAt / 1000) * 1000;
  if (now() < start + 1250) return null;
  const rows = await binance('/api/v3/klines?symbol=' + encodeURIComponent(symbol) + '&interval=1s&startTime=' + start + '&endTime=' + (start + 999) + '&limit=1');
  if (!Array.isArray(rows) || !rows.length || Number(rows[0][0]) !== start) return null;
  const close = Number(rows[0][4]);
  return Number.isFinite(close) && close > 0 ? close : null;
}

function register(app, { store, auth, referral }) {
  const walletCopy = (w) => w && typeof w === 'object' ? JSON.parse(JSON.stringify(w)) : { saldo: 0, transactions: [] };
  const withWallet = async (userId, fn) => {
    let result;
    const r = await store.update('wallets', userId, (cur) => {
      const w = walletCopy(cur);
      w.saldo = money(w.saldo || 0);
      w.transactions = Array.isArray(w.transactions) ? w.transactions : [];
      w.operations = Array.isArray(w.operations) ? w.operations : [];
      const out = fn(w) || {};
      result = out.result;
      if (out.abort) return undefined;
      w.saldo = money(w.saldo);
      if (w.operations.length > 250) w.operations = w.operations.slice(-250);
      return w;
    });
    return { committed: r.committed, wallet: r.value, result };
  };

  app.get('/api/trades', auth, async (req, res) => {
    try {
      if (store.kind !== 'firebase') return res.status(503).json({ erro: 'Operações indisponíveis: armazenamento transacional Firebase obrigatório.' });
      const w = walletCopy(await store.get('wallets', req.user.id));
      const operations = Array.isArray(w.operations) ? w.operations : [];
      res.set('Cache-Control', 'no-store').json({
        saldo: money(w.saldo || 0),
        open: operations.filter(x => x.status === 'open'),
        recent: operations.filter(x => x.status === 'settled').slice(-80).reverse()
      });
    } catch (e) { console.error('[trades:list]', e); res.status(500).json({ erro: 'Não foi possível consultar as operações.' }); }
  });

  app.post('/api/trades/open', auth, async (req, res) => {
    try {
      if (store.kind !== 'firebase') return res.status(503).json({ erro: 'Operações indisponíveis: armazenamento transacional Firebase obrigatório.' });
      const asset = String(req.body.asset || '').toUpperCase();
      const direction = Number(req.body.direction);
      const amount = money(req.body.amount);
      const duration = Number(req.body.duration);
      if (![1, -1].includes(direction)) return res.status(400).json({ erro: 'Direção inválida.' });
      if (!Number.isFinite(amount) || amount < MIN_AMOUNT || amount > MAX_AMOUNT) return res.status(400).json({ erro: 'Valor da operação inválido.' });
      if (!DURATIONS.has(duration)) return res.status(400).json({ erro: 'Tempo de operação inválido.' });

      const symbol = await allowedSymbol(asset);
      // Preço e velas buscados ao mesmo tempo (antes era um depois do outro).
      const [entryPrice, closes] = await Promise.all([ticker(symbol), minuteCloses(symbol)]);
      const payout = volatilityPayout(closes, entryPrice) + (req.user && req.user.vip ? VIP_BONUS : 0);
      const quotedPayout = Number(req.body.quotedPayout);
      // Se o retorno mudou entre a tela e o servidor, não abre: avisa o novo valor para o jogador conferir.
      if (PAYOUTS.includes(quotedPayout) && quotedPayout !== payout) {
        return res.set('Cache-Control', 'no-store').json({ changed: true, asset, payout });
      }
      const createdAt = now();
      const expiresAt = Math.ceil((createdAt + duration * 1000) / 1000) * 1000;
      const operation = {
        id: id(), asset, symbol, direction, amount, entryPrice,
        createdAt, expiresAt, payout, status: 'open'
      };
      const r = await withWallet(req.user.id, (w) => {
        if (w.saldo < amount) return { abort: true, result: 'insufficient' };
        w.saldo = money(w.saldo - amount);
        w.operations.push(operation);
        return { result: 'opened' };
      });
      if (r.result !== 'opened') return res.status(400).json({ erro: 'Saldo insuficiente.' });
      res.set('Cache-Control', 'no-store').json({ operation, saldo: money(r.wallet.saldo) });
    } catch (e) {
      const msg = String(e.message || '');
      const client = /ativo não possui|inválida|Valor da|Direção|Tempo de/.test(msg);
      console.error('[trades:open]', msg);
      res.status(client ? 400 : 503).json({ erro: client ? msg : 'Não foi possível confirmar o preço na Binance. Tente novamente.' });
    }
  });

  async function processDue() {
    if (processing || store.kind !== 'firebase') return;
    processing = true;
    try {
      const wallets = await store.all('wallets');
      for (const userId of Object.keys(wallets || {})) {
        const operations = Array.isArray(wallets[userId] && wallets[userId].operations) ? wallets[userId].operations : [];
        for (const op of operations) {
          if (!op || op.status !== 'open' || op.expiresAt > now()) continue;
          let exitPrice;
          try { exitPrice = await expiryClose(op.symbol, op.expiresAt); }
          catch (e) { console.error('[trades:price]', op.id, e.message); continue; }
          if (!exitPrice) continue; // sem candle confiável, não liquida nem inventa preço
          await withWallet(userId, (w) => {
            const current = w.operations.find(x => x.id === op.id);
            if (!current || current.status !== 'open') return { abort: true, result: 'already_settled' };
            const result = exitPrice === current.entryPrice ? 'e' :
              ((exitPrice > current.entryPrice) === (current.direction > 0) ? 'w' : 'l');
            const profit = result === 'w' ? money(current.amount * current.payout / 100) :
              result === 'l' ? -money(current.amount) : 0;
            if (result === 'w') w.saldo = money(w.saldo + current.amount + profit);
            else if (result === 'e') w.saldo = money(w.saldo + current.amount);
            current.exitPrice = exitPrice;
            current.result = result;
            current.profit = profit;
            current.settledAt = now();
            current.status = 'settled';
            current.priceSource = 'binance_spot_1s_kline';
            // Movimentação (para o Indique e Ganhe): toda operação encerrada conta, ganhando ou perdendo.
            w.mov = money((w.mov || 0) + current.amount);
            // Carteira promocional (bônus de indicação): libera para saque depois de movimentar 100% do bônus.
            if (w.promoNeed > 0) {
              w.promoNeed = money(Math.max(0, w.promoNeed - current.amount));
              if (w.promoNeed === 0) w.promo = 0;
            }
            if (w.promo > 0 && w.saldo < w.promo) w.promo = money(Math.max(0, w.saldo)); // bônus perdido em operações não trava o resto
            return { result: 'settled' };
          }).then((r) => { if (r && r.result === 'settled' && referral) referral.onActivity(userId); });
        }
      }
    } catch (e) { console.error('[trades:worker]', e); }
    finally { processing = false; }
  }
  refreshExchangeInfo().catch(e => console.warn('[trades:exchangeInfo]', e.message));
  const timer = setInterval(processDue, 1000);
  if (timer.unref) timer.unref();
  processDue();
}

module.exports = { register };
