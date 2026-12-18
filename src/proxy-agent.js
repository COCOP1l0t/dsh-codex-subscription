import { Agent as HttpsAgent } from 'node:https'
import { connect as netConnect, isIP } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { HttpsProxyAgent } from 'https-proxy-agent'
import { ProxyAgent } from 'undici'

const LOOPBACK_BYPASS = ['localhost', '127.0.0.1', '::1']
const SOCKS5_PROTOCOLS = new Set(['socks5:', 'socks5h:'])

export function isSocks5Proxy(proxyUrl) {
  if (typeof proxyUrl !== 'string') return false
  try {
    return SOCKS5_PROTOCOLS.has(new URL(proxyUrl).protocol.toLowerCase())
  } catch {
    return false
  }
}

export function appendLoopbackBypass(rawNoProxy) {
  const entries = []
  for (const part of String(rawNoProxy ?? '').split(/[\s,]+/u)) {
    const entry = part.trim()
    if (entry !== '' && !entries.includes(entry)) entries.push(entry)
  }
  for (const entry of LOOPBACK_BYPASS) {
    if (!entries.includes(entry)) entries.push(entry)
  }
  return entries.join(',')
}

function buildSocks5Address(host) {
  if (isIP(host) === 4) {
    return Buffer.from([0x01, ...host.split('.').map(part => Number(part) & 0xff)])
  }
  const hostBytes = Buffer.from(host, 'utf8')
  if (hostBytes.length === 0 || hostBytes.length > 255) {
    throw new TypeError('Invalid SOCKS5 target host')
  }
  return Buffer.concat([Buffer.from([0x03, hostBytes.length]), hostBytes])
}

function createSocketReader(socket) {
  let buffer = Buffer.alloc(0)
  let settled = false
  let waiting
  let failure

  const fail = error => {
    if (settled) return
    settled = true
    failure = error
    if (waiting) {
      const { reject } = waiting
      waiting = undefined
      reject(error)
    }
  }

  const onData = chunk => {
    buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk])
    if (waiting && buffer.length >= waiting.count) {
      const { count, resolve } = waiting
      waiting = undefined
      const slice = buffer.subarray(0, count)
      buffer = buffer.subarray(count)
      resolve(slice)
    }
  }

  const onClose = () => fail(Object.assign(new Error('SOCKS5 proxy closed connection during handshake'), { code: 'ECONNRESET' }))
  const onError = error => fail(error)

  socket.on('data', onData)
  socket.once('close', onClose)
  socket.once('error', onError)

  return {
    readExact(count) {
      if (buffer.length >= count) {
        const slice = buffer.subarray(0, count)
        buffer = buffer.subarray(count)
        return Promise.resolve(slice)
      }
      if (failure) return Promise.reject(failure)
      return new Promise((resolve, reject) => {
        waiting = { count, resolve, reject }
      })
    },
    detach() {
      socket.off('data', onData)
      socket.off('close', onClose)
      socket.off('error', onError)
      if (buffer.length > 0) {
        const leftover = buffer
        buffer = Buffer.alloc(0)
        socket.unshift(leftover)
      }
    },
  }
}

function writeAll(socket, data) {
  return new Promise((resolve, reject) => {
    socket.write(data, error => (error ? reject(error) : resolve()))
  })
}

export class Socks5HttpsAgent extends HttpsAgent {
  constructor(proxyUrl, options = {}) {
    super(options)
    const parsed = new URL(proxyUrl)
    this.proxyHost = parsed.hostname.replace(/^\[|\]$/gu, '')
    this.proxyPort = parsed.port ? Number(parsed.port) : 1080
    this.proxyUsername = parsed.username ? decodeURIComponent(parsed.username) : ''
    this.proxyPassword = parsed.password ? decodeURIComponent(parsed.password) : ''
    this.proxySignal = options.signal
  }

  createConnection(options, callback) {
    const targetHost = String(options.host ?? options.hostname ?? '').replace(/^\[|\]$/gu, '')
    const targetPort = Number(options.port || 443)
    const signals = [this.proxySignal, options.signal].filter(Boolean)
    const signal = signals.length > 1 ? AbortSignal.any(signals) : signals[0]
    if (signal?.aborted) {
      queueMicrotask(() => callback(signal.reason ?? Object.assign(new Error('Aborted'), { name: 'AbortError' })))
      return
    }

    const rawSocket = netConnect({ host: this.proxyHost, port: this.proxyPort })
    const onAbort = () => {
      rawSocket.destroy(signal.reason ?? Object.assign(new Error('Aborted'), { name: 'AbortError' }))
    }
    signal?.addEventListener('abort', onAbort, { once: true })

    ;(async () => {
      await new Promise((resolve, reject) => {
        const onConnect = () => { rawSocket.off('error', onError); resolve() }
        const onError = error => { rawSocket.off('connect', onConnect); reject(error) }
        rawSocket.once('connect', onConnect)
        rawSocket.once('error', onError)
      })
      const reader = createSocketReader(rawSocket)
      try {
        const hasAuth = this.proxyUsername !== '' || this.proxyPassword !== ''
        await writeAll(rawSocket, hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]))
        const greeting = await reader.readExact(2)
        if (greeting[0] !== 0x05) throw Object.assign(new Error('Invalid SOCKS5 proxy greeting'), { code: 'ECONNREFUSED' })
        if (greeting[1] === 0xff) {
          throw Object.assign(new Error('SOCKS5 proxy authentication required (407)'), { code: 'EPROXYAUTH', statusCode: 407 })
        }
        if (greeting[1] === 0x02) {
          const userBuf = Buffer.from(this.proxyUsername, 'utf8')
          const passBuf = Buffer.from(this.proxyPassword, 'utf8')
          if (userBuf.length > 255 || passBuf.length > 255) {
            throw Object.assign(new Error('SOCKS5 proxy credentials exceed 255 bytes'), { code: 'EPROXYAUTH', statusCode: 407 })
          }
          await writeAll(rawSocket, Buffer.concat([Buffer.from([0x01, userBuf.length]), userBuf, Buffer.from([passBuf.length]), passBuf]))
          const authReply = await reader.readExact(2)
          if (authReply[1] !== 0x00) {
            throw Object.assign(new Error('SOCKS5 proxy authentication failed (407)'), { code: 'EPROXYAUTH', statusCode: 407 })
          }
        } else if (greeting[1] !== 0x00) {
          throw Object.assign(new Error('Unsupported SOCKS5 proxy authentication method'), { code: 'ECONNREFUSED' })
        }

        const addr = buildSocks5Address(targetHost)
        const portBuf = Buffer.alloc(2)
        portBuf.writeUInt16BE(targetPort, 0)
        await writeAll(rawSocket, Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addr, portBuf]))
        const header = await reader.readExact(4)
        if (header[0] !== 0x05 || header[1] !== 0x00) {
          throw Object.assign(new Error(`SOCKS5 CONNECT failed (0x${header[1].toString(16)})`), { code: 'ECONNREFUSED' })
        }
        if (header[3] === 0x01) await reader.readExact(6)
        else if (header[3] === 0x04) await reader.readExact(18)
        else if (header[3] === 0x03) {
          const [domainLen] = await reader.readExact(1)
          await reader.readExact(domainLen + 2)
        } else {
          throw Object.assign(new Error('Unsupported SOCKS5 reply address type'), { code: 'ECONNREFUSED' })
        }
        reader.detach()
      } catch (error) {
        reader.detach()
        throw error
      }

      signal?.removeEventListener('abort', onAbort)
      const tlsSocket = tlsConnect({
        ...options,
        socket: rawSocket,
        servername: options.servername ?? (isIP(targetHost) ? undefined : targetHost),
      })
      callback(null, tlsSocket)
    })().catch(error => {
      signal?.removeEventListener('abort', onAbort)
      rawSocket.destroy()
      callback(error)
    })
  }
}

export function createProxyHttpsAgent(proxyUrl, options = {}) {
  if (!proxyUrl) return undefined
  return isSocks5Proxy(proxyUrl)
    ? new Socks5HttpsAgent(proxyUrl, options)
    : new HttpsProxyAgent(proxyUrl, options)
}

export function buildUndiciProxyAgent(proxyUrl, extraOptions = {}) {
  const uri = new URL(proxyUrl)
  if (uri.protocol === 'socks5h:') uri.protocol = 'socks5:'
  if (uri.protocol === 'socks5:') {
    const username = uri.username ? decodeURIComponent(uri.username) : undefined
    const password = uri.password ? decodeURIComponent(uri.password) : undefined
    return new ProxyAgent({
      ...extraOptions,
      uri: uri.href,
      ...(username !== undefined ? { username } : {}),
      ...(password !== undefined ? { password } : {}),
    })
  }
  const token = uri.username || uri.password
    ? `Basic ${Buffer.from(`${decodeURIComponent(uri.username)}:${decodeURIComponent(uri.password)}`).toString('base64')}`
    : undefined
  uri.username = ''
  uri.password = ''
  return new ProxyAgent({
    ...extraOptions,
    uri: uri.href,
    ...(token ? { token } : {}),
  })
}
