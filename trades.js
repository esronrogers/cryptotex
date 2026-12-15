// Cryptotex — operações com saldo e liquidação autoritativos no servidor.
// A carteira e as operações ficam no MESMO documento transacional usado pelo ZPIX.
const crypto = require('crypto');
const API = 'https://api.binance.com';
const MIN_AMOUNT = 1;
const MAX_AMOUNT = 5000;
const DURATIONS = new Set([60, 300, 900]);
const money = (n) => Math.round(Number(n) * 100) / 100;
const key = (s) => String(s || '').replace(/[.#$\[\]\/]/g, '_').slice(0, 200);
const now = () => Date.now();
const id = () => crypto.randomBytes(16).toString('hex');
let exchangeInfoCache = { at: 0, symbols: new Set() };
const displayQuoteCache = new Map();
let processing = false;

async function binance(path) {
  let lastError;
  for (const host of [API, 'https://data-api.binance.vision']) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 7000);
    try {
      const r = await fetch(host + path, { headers: { Accept: 'application/json' }, signal: ctrl.signal, cache: 'no-store' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return await r.json();
    } catch (e) { lastError = e; }
    finally { clearTimeout(timer); }
  }
  throw new Error('Binance indisponível: ' + (lastError && lastError.message || 'sem resposta'));
}
async function allowedSymbol(asset) {
  if (now() - exchangeInfoCache.at > 10 * 60 * 1000) {
    const data = await binance('/api/v3/exchangeInfo');
    exchangeInfoCache = { at: now(), symbols: new Set((data.symbols || [])
      .filter(s => s.status === 'TRADING' && s.isSpotTradingAllowed !== false && s.quoteAsset === 'USDT')
      .map(s => s.symbol)) };
  }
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

// Replica no servidor a regra original do aplicativo (candles de 1 minuto).
async function payoutQuote(asset) {
  const symbol = await allowedSymbol(asset);
  const rows = await binance('/api/v3/klines?symbol=' + encodeURIComponent(symbol) + '&interval=1m&limit=200');
  if (!Array.isArray(rows) || rows.length < 17) throw new Error('Histórico insuficiente para calcular a volatilidade.');
  const candles = rows.map(x => ({ c: Number(x[4]) }));
  if (candles.some(x => !Number.isFinite(x.c) || x.c <= 0)) throw new Error('Histórico inválido recebido da Binance.');
  const price = await ticker(symbol);
  const returns = [];
  for (let i = Math.max(1, candles.length - 90); i < candles.length; i++) {
    const value = Math.log(candles[i].c / candles[i - 1].c);
    if (Number.isFinite(value)) returns.push(value);
  }
  if (returns.length < 10) throw new Error('Histórico insuficiente para calcular a volatilidade.');
  const mean = returns.reduce((sum, value) => sum + value, 0) / returns.length;
  const variance = returns.reduce((sum, value) => sum + (value - mean) ** 2, 0) / returns.length;
  const volatility = Math.max(Math.sqrt(variance) / Math.sqrt(60), 0.00002);
  const length = candles.length;
  const z5 = Math.abs(Math.log(price / candles[length - 6].c)) / (volatility * Math.sqrt(300));
  const z15 = Math.abs(Math.log(price / candles[length - 16].c)) / (volatility * Math.sqrt(900));
  const z = Math.max(z5, z15);
  const payout = z >= 3.6 ? 25 : z >= 2.6 ? 28 : 85;
  return { symbol, price, payout, quoteAt: now() };
}

// Cotação curta apenas para os selos visuais; a abertura da operação sempre recalcula sem cache.
async function displayPayoutQuote(asset) {
  const symbol = await allowedSymbol(asset);
  const cached = displayQuoteCache.get(symbol);
  if (cached && now() - cached.quoteAt < 6000) return cached;
  const quote = await payoutQuote(asset);
  displayQuoteCache.set(symbol, quote);
  if (displayQuoteCache.size > 100) {
    for (const [key, value] of displayQuoteCache) if (now() - value.quoteAt > 30000) displayQuoteCache.delete(key);
  }
  return quote;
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

function register(app, { store, auth }) {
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

  app.get('/api/trades/quote', auth, async (req, res) => {
    try {
      const asset = String(req.query.asset || '').toUpperCase();
      const quote = await payoutQuote(asset);
      res.set('Cache-Control', 'no-store').json({ asset, ...quote });
    } catch (e) {
      const msg = String(e.message || '');
      const client = /ativo não possui|Histórico|inválido/.test(msg);
      res.status(client ? 400 : 503).json({ erro: client ? msg : 'Não foi possível calcular o retorno com a Binance. Tente novamente.' });
    }
  });

  app.get('/api/trades/quotes', auth, async (req, res) => {
    try {
      const assets = [...new Set(String(req.query.assets || '').toUpperCase().split(',').map(x => x.trim()).filter(Boolean))];
      if (!assets.length || assets.length > 40 || assets.some(x => !/^[A-Z0-9]{2,20}$/.test(x))) {
        return res.status(400).json({ erro: 'Lista de moedas inválida.' });
      }
      const quotes = {};
      // Limita a concorrência para não sobrecarregar a Binance nem o servidor.
      for (let i = 0; i < assets.length; i += 10) {
        await Promise.all(assets.slice(i, i + 10).map(async asset => {
          try {
            const q = await displayPayoutQuote(asset);
            quotes[asset] = { payout: q.payout, quoteAt: q.quoteAt };
          } catch (e) {
            quotes[asset] = { error: true };
          }
        }));
      }
      res.set('Cache-Control', 'no-store').json({ quotes, quoteAt: now() });
    } catch (e) {
      console.error('[trades:quotes]', e);
      res.status(503).json({ erro: 'Não foi possível atualizar os retornos das moedas.' });
    }
  });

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

      const quotedPayout = Number(req.body.quotedPayout);
      const quoteAt = Number(req.body.quoteAt);
      if (![25, 28, 85].includes(quotedPayout) || !Number.isFinite(quoteAt) || now() - quoteAt < 0 || now() - quoteAt > 10000) {
        return res.status(409).json({ erro: 'A cotação do retorno expirou. Confira o percentual atualizado antes de operar.', refreshQuote: true });
      }
      const quote = await payoutQuote(asset);
      if (quote.payout !== quotedPayout) {
        return res.status(200).json({ changed: true, asset, payout: quote.payout, quoteAt: quote.quoteAt, price: quote.price });
      }
      const symbol = quote.symbol;
      const entryPrice = quote.price;
      const createdAt = now();
      const expiresAt = Math.ceil((createdAt + duration * 1000) / 1000) * 1000;
      const operation = {
        id: id(), asset, symbol, direction, amount, entryPrice,
        createdAt, expiresAt, payout: quote.payout, status: 'open'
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
            return { result: 'settled' };
          });
        }
      }
    } catch (e) { console.error('[trades:worker]', e); }
    finally { processing = false; }
  }
  const timer = setInterval(processDue, 1000);
  if (timer.unref) timer.unref();
  processDue();
}

module.exports = { register };
