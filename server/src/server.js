import 'dotenv/config'
import express from 'express'
import cors from 'cors'
import jwt from 'jsonwebtoken'
import fetch from 'node-fetch'
import crypto from 'crypto'
import { Api, JsonRpc, Serialize } from 'eosjs'
import { Signature, Transaction, Checksum256 } from '@greymass/eosio'

const {
  PORT,
  CHAIN_ID,
  CHAIN_URL,
  NFT_COLLECTION,
  ATOMICASSETS_CONTRACT,
  JWT_SECRET,
  CORS_ORIGIN = 'http://localhost:5173',
  NONCE_TTL_SECONDS = '300'
} = process.env

if (!CHAIN_ID || !CHAIN_URL || !NFT_COLLECTION || !ATOMICASSETS_CONTRACT || !JWT_SECRET) {
  console.warn('Attenzione: alcune ENV richieste non sono impostate.')
}

const app = express()
app.use(express.json({ limit: '1mb' }))

// CORS whitelist (supporta più origini)
const allowedOrigins = CORS_ORIGIN.split(',').map(s => s.trim()).filter(Boolean)
app.use(cors({
  origin(origin, cb) {
    if (!origin) return cb(null, true) // es. curl/postman
    const ok = allowedOrigins.includes(origin)
    return cb(null, ok)
  },
  credentials: true
}))

// RPC/API EOSIO
const rpc = new JsonRpc(CHAIN_URL, { fetch })
const api = new Api({ rpc, textDecoder: new TextDecoder(), textEncoder: new TextEncoder() })

// Nonce store in-memory (su free tier può “sparire” dopo sleep/redeploy)
const nonces = new Map()
const ttlMs = parseInt(NONCE_TTL_SECONDS, 10) * 1000
function genNonce() { return crypto.randomBytes(16).toString('hex') }
function saveNonce(nonce) { nonces.set(nonce, Date.now() + ttlMs) }
function consumeNonce(nonce) {
  const exp = nonces.get(nonce)
  if (!exp) return false
  nonces.delete(nonce)
  return Date.now() <= exp
}

// Verifica ownership NFT (atomicassets)
async function checkNftOwnership(account) {
  const res = await rpc.get_table_rows({
    code: ATOMICASSETS_CONTRACT,
    scope: account,
    table: 'assets',
    json: true,
    limit: 1000
  })
  if (!res.rows?.length) return false
  return res.rows.some(r => r.collection_name === NFT_COLLECTION)
}

// Verifica firma + intenzione (transfer self->self con memo login:<nonce>)
async function verifySignatureAndIntent({ account, permission, nonce, signatures, serializedTxHex }) {
  if (!signatures?.length) throw new Error('Nessuna firma')

  // Deserializza tx per leggere azioni e memo
  const serialized = Serialize.hexToUint8Array(serializedTxHex)
  const trxWithActions = await api.deserializeTransactionWithActions(serialized)
  const actions = trxWithActions.actions || []

  const transfer = actions.find(a => a.account === 'eosio.token' && a.name === 'transfer')
  if (!transfer) throw new Error('Azione transfer mancante')
  if (!transfer.authorization?.some(a => a.actor === account && a.permission === permission)) {
    throw new Error('Authorization non coerente')
  }

  const { from, to, memo } = transfer.data || {}
  if (from !== account || to !== account) throw new Error('Transfer deve essere self->self')
  if (memo !== `login:${nonce}`) throw new Error('Memo/nonce non valido')

  // Verifica crittografica: chain-id + serializedTx + 32 bytes zero (context-free)
  const trx = Transaction.from(trxWithActions)
  const digest = trx.signingDigest(Checksum256.from(CHAIN_ID))
  const pub = Signature.from(signatures[0]).recoverDigest(digest)
  const pubKey = pub.toString()

  // Verifica chiave contro account@permission
  const acc = await rpc.get_account(account)
  const perm = acc.permissions.find(p => p.perm_name === permission)
  if (!perm) throw new Error('Permission inesistente')
  const { threshold = 1, keys = [] } = perm.required_auth
  const weight = keys.filter(k => k.key === pubKey).reduce((s, k) => s + (k.weight || 0), 0)
  if (weight < threshold) throw new Error('Chiave non soddisfa threshold')

  return true
}

// Healthcheck (per Render)
app.get('/healthz', (req, res) => res.json({ ok: true }))

// 1) Challenge
app.get('/api/auth/nonce', (req, res) => {
  const nonce = genNonce()
  saveNonce(nonce)
  res.json({ nonce, expiresIn: parseInt(NONCE_TTL_SECONDS, 10) })
})

// 2) Verifica + JWT
app.post('/api/auth/verify', async (req, res) => {
  try {
    const { account, permission, nonce, signatures, serializedTransactionHex } = req.body || {}
    if (!account || !permission || !nonce || !serializedTransactionHex) {
      return res.status(400).json({ error: 'Parametri mancanti' })
    }

    if (!consumeNonce(nonce)) {
      return res.status(400).json({ error: 'Nonce scaduto o non valido' })
    }

    await verifySignatureAndIntent({
      account, permission, nonce, signatures, serializedTxHex: serializedTransactionHex
    })

    const hasNFT = await checkNftOwnership(account)

    const token = jwt.sign(
      { sub: account, perm: permission, chainId: CHAIN_ID, hasNFT },
      JWT_SECRET,
      { expiresIn: '1h' }
    )

    res.json({ token, hasNFT })
  } catch (e) {
    console.error(e)
    res.status(400).json({ error: e.message || 'Verifica fallita' })
  }
})

// 3) Endpoint protetto esempio
function auth(req, res, next) {
  const h = req.headers.authorization || ''
  const token = h.startsWith('Bearer ') ? h.slice(7) : null
  if (!token) return res.status(401).json({ error: 'Token mancante' })
  try {
    req.user = jwt.verify(token, JWT_SECRET)
    next()
  } catch {
    res.status(401).json({ error: 'Token non valido' })
  }
}

app.get('/api/protected', auth, (req, res) => {
  if (!req.user.hasNFT) return res.status(403).json({ error: 'NFT richiesto' })
  res.json({ secret: 'Contenuto protetto 🎉' })
})

const port = Number(PORT) || 3000
app.listen(port, () => console.log(`Backend in ascolto su :${port}`))