import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer as createHttpsServer } from 'node:https'
import { connect as netConnect, createServer as createNetServer } from 'node:net'
import test from 'node:test'

import { resolveCodexProxy } from '../src/oauth-proxy.js'
import { createCodexNetworkTransport, fetchThroughProxy, probeCodexProxy } from '../src/oauth-network.js'
import { appendLoopbackBypass, buildUndiciProxyAgent, createProxyHttpsAgent, isSocks5Proxy } from '../src/proxy-agent.js'
import { PROXY_URL_FIELD, normalizeProxyUrl, parseProxyUrl } from '../src/settings-contract.js'
import { createSubscriptionRpcHandler } from '../src/subscription-rpc.js'

const LOOPBACK_CERT = readFileSync(new URL('./fixtures/model-sse-tls/loopback-cert.pem', import.meta.url), 'utf8')
const LOOPBACK_KEY = readFileSync(new URL('./fixtures/model-sse-tls/loopback-key.pem', import.meta.url), 'utf8')

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(server.address().port))
  })
}

function close(server) {
  return new Promise(resolve => server.close(() => resolve()))
}

function createLoopbackSocks5Server({ expectedAuth, targetPort, onConnect }) {
  const sockets = new Set()
  const server = createNetServer(client => {
    sockets.add(client)
    client.once('close', () => sockets.delete(client))
    let stage = 'greeting'
    let buffer = Buffer.alloc(0)
    let upstream

    const consume = () => {
      if (stage === 'greeting') {
        if (buffer.length < 2) return
        const nmethods = buffer[1]
        if (buffer.length < 2 + nmethods) return
        const methods = [...buffer.subarray(2, 2 + nmethods)]
        buffer = buffer.subarray(2 + nmethods)
        if (expectedAuth) {
          if (!methods.includes(0x02)) {
            client.end(Buffer.from([0x05, 0xff]))
            return
          }
          client.write(Buffer.from([0x05, 0x02]))
          stage = 'auth'
        } else {
          client.write(Buffer.from([0x05, 0x00]))
          stage = 'request'
        }
      }
      if (stage === 'auth') {
        if (buffer.length < 2) return
        const ulen = buffer[1]
        if (buffer.length < 2 + ulen + 1) return
        const plen = buffer[2 + ulen]
        if (buffer.length < 3 + ulen + plen) return
        const user = buffer.subarray(2, 2 + ulen).toString('utf8')
        const pass = buffer.subarray(3 + ulen, 3 + ulen + plen).toString('utf8')
        buffer = buffer.subarray(3 + ulen + plen)
        if (user !== expectedAuth.username || pass !== expectedAuth.password) {
          client.end(Buffer.from([0x01, 0x01]))
          return
        }
        client.write(Buffer.from([0x01, 0x00]))
        stage = 'request'
      }
      if (stage === 'request') {
        if (buffer.length < 5) return
        const atyp = buffer[3]
        let host
        let headerLen
        if (atyp === 0x01) {
          if (buffer.length < 10) return
          host = [...buffer.subarray(4, 8)].join('.')
          headerLen = 10
        } else if (atyp === 0x03) {
          const len = buffer[4]
          if (buffer.length < 5 + len + 2) return
          host = buffer.subarray(5, 5 + len).toString('utf8')
          headerLen = 5 + len + 2
        } else {
          client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          return
        }
        const port = buffer.readUInt16BE(headerLen - 2)
        const leftover = buffer.subarray(headerLen)
        buffer = Buffer.alloc(0)
        stage = 'tunnel'
        onConnect?.({ host, port })
        upstream = netConnect({ host: '127.0.0.1', port: targetPort }, () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
          if (leftover.length) upstream.write(leftover)
          client.pipe(upstream)
          upstream.pipe(client)
        })
        upstream.on('error', () => client.destroy())
        client.on('error', () => upstream?.destroy())
      }
    }

    client.on('data', chunk => {
      if (stage === 'tunnel') return
      buffer = Buffer.concat([buffer, chunk])
      consume()
    })
  })
  return { server, destroySockets: () => { for (const socket of sockets) socket.destroy() } }
}

test('parseProxyUrl and normalizeProxyUrl accept HTTP/HTTPS/SOCKS5/SOCKS5H and reject unsupported schemes', () => {
  assert.equal(parseProxyUrl(''), '')
  assert.equal(parseProxyUrl('   '), '')
  assert.equal(parseProxyUrl('127.0.0.1:7890'), 'http://127.0.0.1:7890')
  assert.equal(parseProxyUrl('http://127.0.0.1:7890/'), 'http://127.0.0.1:7890')
  assert.equal(parseProxyUrl('https://proxy.example:8443'), 'https://proxy.example:8443')
  assert.equal(parseProxyUrl('http://alice:s3cret@127.0.0.1:7890'), 'http://alice:s3cret@127.0.0.1:7890')
  assert.equal(parseProxyUrl('socks5://127.0.0.1:1080'), 'socks5://127.0.0.1:1080')
  assert.equal(parseProxyUrl('socks5h://alice:pass@127.0.0.1:1080'), 'socks5h://alice:pass@127.0.0.1:1080')
  assert.equal(parseProxyUrl('socks4://127.0.0.1:1080'), undefined)
  assert.equal(parseProxyUrl('ftp://127.0.0.1:21'), undefined)
  assert.equal(parseProxyUrl('http://127.0.0.1:7890 bad'), undefined)
  assert.equal(parseProxyUrl(null), undefined)
  assert.equal(normalizeProxyUrl('socks4://127.0.0.1:1080'), '')
  assert.equal(isSocks5Proxy('socks5://127.0.0.1:1080'), true)
  assert.equal(isSocks5Proxy('socks5h://127.0.0.1:1080'), true)
  assert.equal(isSocks5Proxy('http://127.0.0.1:7890'), false)
  assert.equal(appendLoopbackBypass('corp.local,127.0.0.1'), 'corp.local,127.0.0.1,localhost,::1')
})

test('configured Codex proxy overrides environment and NO_PROXY only for Codex resolution without mutating process.env', async () => {
  const beforeEnv = { ...process.env }
  let configured = 'socks5://127.0.0.1:1080'
  const route = await resolveCodexProxy({
    proxyUrl: () => configured,
    env: { HTTPS_PROXY: 'http://127.0.0.1:9999', NO_PROXY: '*' },
    target: new URL('https://chatgpt.com/'),
  })
  assert.deepEqual(route, { url: 'socks5://127.0.0.1:1080', source: 'proxy' })

  configured = ''
  const fallback = await resolveCodexProxy({
    proxyUrl: () => configured,
    env: { HTTPS_PROXY: 'http://127.0.0.1:9999' },
    target: new URL('https://chatgpt.com/'),
  })
  assert.deepEqual(fallback, { url: 'http://127.0.0.1:9999/', source: 'environment' })
  assert.deepEqual({ ...process.env }, beforeEnv)
})

test('Codex network transport proxies only Codex hosts and leaves other hosts and global fetch untouched', async () => {
  const seenDirect = []
  const seenProxied = []
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input) => {
    seenDirect.push(String(input))
    return new Response('direct')
  }
  try {
    const transport = createCodexNetworkTransport({
      proxyUrl: () => 'http://127.0.0.1:7890',
      fetchThroughProxy: async (input, _init, proxyUrl) => {
        seenProxied.push({ url: String(input), proxyUrl })
        return new Response('proxied')
      },
    })
    await transport.fetch('oauth', 'https://auth.openai.com/oauth/token')
    await transport.fetch('quota', 'https://chatgpt.com/backend-api/wham/usage')
    await transport.fetch('quota', 'https://api.deepseek.com/v1/chat/completions')
    await globalThis.fetch('https://example.com/outside-codex')
    await transport.dispose()
  } finally {
    globalThis.fetch = originalFetch
  }

  assert.deepEqual(seenProxied, [
    { url: 'https://auth.openai.com/oauth/token', proxyUrl: 'http://127.0.0.1:7890/' },
    { url: 'https://chatgpt.com/backend-api/wham/usage', proxyUrl: 'http://127.0.0.1:7890/' },
  ])
  assert.deepEqual(seenDirect, [
    'https://api.deepseek.com/v1/chat/completions',
    'https://example.com/outside-codex',
  ])
})

test('SOCKS5 and SOCKS5H tunnels work end-to-end with authentication and reject wrong credentials with 407', async () => {
  const httpsServer = createHttpsServer({ key: LOOPBACK_KEY, cert: LOOPBACK_CERT }, (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok-via-socks5')
  })
  const httpsPort = await listen(httpsServer)
  const seenTargets = []
  const socks = createLoopbackSocks5Server({
    expectedAuth: { username: 'codex', password: 'secret' },
    targetPort: httpsPort,
    onConnect: target => seenTargets.push(target),
  })
  const socksPort = await listen(socks.server)
  try {
    const response = await fetchThroughProxy(
      `https://localhost:${httpsPort}/test`,
      { method: 'GET' },
      `socks5h://codex:secret@127.0.0.1:${socksPort}`,
      { ca: LOOPBACK_CERT },
    )
    assert.equal(response.status, 200)
    assert.equal(await response.text(), 'ok-via-socks5')
    assert.deepEqual(seenTargets, [{ host: 'localhost', port: httpsPort }])

    const badAuth = await probeCodexProxy(`socks5://codex:wrong@127.0.0.1:${socksPort}`, {
      targetUrl: `https://localhost:${httpsPort}/test`,
      fetchThroughProxy: (input, init, proxyUrl) => fetchThroughProxy(input, init, proxyUrl, { ca: LOOPBACK_CERT }),
    })
    assert.equal(badAuth.ok, false)
    assert.equal(badAuth.code, 'proxy-auth')
    assert.doesNotMatch(JSON.stringify(badAuth), /secret|wrong|127\.0\.0\.1/)

    const okProbe = await probeCodexProxy(`socks5://codex:secret@127.0.0.1:${socksPort}`, {
      targetUrl: `https://localhost:${httpsPort}/test`,
      fetchThroughProxy: (input, init, proxyUrl) => fetchThroughProxy(input, init, proxyUrl, { ca: LOOPBACK_CERT }),
    })
    assert.equal(okProbe.ok, true)
    assert.equal(okProbe.status, 200)
    assert.doesNotMatch(JSON.stringify(okProbe), /secret|127\.0\.0\.1/)

    const undiciAgent = buildUndiciProxyAgent(`socks5h://codex:secret@127.0.0.1:${socksPort}`)
    await undiciAgent.close()
    assert.ok(createProxyHttpsAgent(`socks5://127.0.0.1:${socksPort}`))
  } finally {
    socks.destroySockets()
    await close(socks.server)
    await close(httpsServer)
  }
})

test('preferences/update and proxy/test RPC validate and persist proxyUrl cleanly', async () => {
  let saved = { writable: true, [PROXY_URL_FIELD]: '' }
  const tested = []
  const handler = createSubscriptionRpcHandler({
    authHandler: async () => ({ ok: true, value: {} }),
    preferences: {
      status: () => ({ ...saved }),
      update: async patch => { saved = { ...saved, ...patch } },
    },
    testProxy: async proxyUrl => {
      tested.push(proxyUrl)
      return { ok: true, status: 200, elapsedMs: 12 }
    },
  })
  const signal = new AbortController().signal

  const invalid = await handler('preferences/update', { [PROXY_URL_FIELD]: 'socks4://127.0.0.1:1080' }, signal)
  assert.equal(invalid.ok, false)
  assert.equal(invalid.error.code, 'invalid-input')

  const updated = await handler('preferences/update', { [PROXY_URL_FIELD]: '127.0.0.1:7890' }, signal)
  assert.equal(updated.ok, true)
  assert.equal(updated.value[PROXY_URL_FIELD], 'http://127.0.0.1:7890')

  const testSaved = await handler('proxy/test', {}, signal)
  assert.deepEqual(testSaved, { ok: true, value: { ok: true, status: 200, elapsedMs: 12 } })
  assert.deepEqual(tested, ['http://127.0.0.1:7890'])

  const cleared = await handler('preferences/update', { [PROXY_URL_FIELD]: '' }, signal)
  assert.equal(cleared.ok, true)
  assert.equal(cleared.value[PROXY_URL_FIELD], '')
})
