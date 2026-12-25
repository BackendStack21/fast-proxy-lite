'use strict'

/* Regressions: remote connections shared between clients, ownership of custom payload streams */

const { describe, it, before, after, beforeEach } = require('node:test')
const expect = require('chai').expect
const http = require('http')
const net = require('net')
const { PassThrough } = require('stream')
const fastProxy = require('../index')
const { enforceFraming } = require('../lib/utils')

const OK = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'

const listen = server => new Promise(resolve => {
  server.listen(0, '127.0.0.1', () => resolve(server.address().port))
})

const send = (port, { method = 'GET', path = '/', headers, body, agent } = {}) => new Promise((resolve, reject) => {
  const req = http.request({ host: '127.0.0.1', port, method, path, headers, agent }, res => {
    let data = ''
    res.on('data', chunk => { data += chunk })
    res.on('end', () => resolve({ status: res.statusCode, body: data, headers: res.headers }))
    res.on('error', reject)
  })
  req.setTimeout(2000, () => req.destroy(new Error('no response')))
  req.on('error', reject)
  req.end(body)
})

describe('Framing: enforceFraming', () => {
  it('should remove the framing headers of requests without payload', () => {
    expect(enforceFraming({ 'Content-Length': '5', 'transfer-encoding': 'chunked', a: '1' }, false, undefined))
      .to.deep.equal({ a: '1' })
  })

  it('should always send the actual length', () => {
    expect(enforceFraming({ 'content-length': '50' }, false, 7)).to.deep.equal({ 'content-length': 7 })
    expect(enforceFraming({}, false, 7)).to.deep.equal({ 'content-length': 7 })
    expect(enforceFraming({ 'Content-Length': '50' }, true, '7')).to.deep.equal({ 'content-length': '7' })
  })

  it('should chunk streams of unknown length', () => {
    const chunked = { 'transfer-encoding': 'chunked' }
    expect(enforceFraming({}, true, undefined)).to.deep.equal(chunked)
    expect(enforceFraming({ 'content-length': 'abc' }, true, undefined)).to.deep.equal(chunked)
    expect(enforceFraming({ 'content-length': '-1' }, true, undefined)).to.deep.equal(chunked)
    expect(enforceFraming({ 'content-length': 6 }, true, undefined)).to.deep.equal({ 'content-length': 6 })
  })

  it('should not use the client content-length for other payloads', () => {
    const chunked = { 'transfer-encoding': 'chunked' }
    expect(enforceFraming({ 'content-length': '6' }, true, undefined, '6')).to.deep.equal(chunked)
    expect(enforceFraming({ 'content-length': 6 }, true, undefined, '6')).to.deep.equal(chunked)
    expect(enforceFraming({ 'content-length': '7' }, true, undefined, '6')).to.deep.equal({ 'content-length': '7' })
  })

  it('should support raw headers', () => {
    const expected = { a: ['1', '2', '3'], b: '4', 'content-length': '7' }
    expect(enforceFraming(['a', '1', 'a', '2', 'b', '4', 'Content-Length', '9', 'a', '3'], true, '7')).to.deep.equal(expected)
    expect(enforceFraming([['a', '1'], ['a', '2'], ['b', '4'], ['content-length', '9'], ['a', '3']], true, '7')).to.deep.equal(expected)
    expect(enforceFraming([], false, undefined)).to.deep.equal({})
  })

  it('should not forward trailer announcements', () => {
    expect(enforceFraming({ Trailer: 'x', a: '1' }, false, undefined)).to.deep.equal({ a: '1' })
  })

  it('should never send both headers, nor codings that are not applied', () => {
    const chunked = { 'transfer-encoding': 'chunked' }
    expect(enforceFraming({ 'Transfer-Encoding': 'gzip', 'content-length': '5' }, true, '5')).to.deep.equal(chunked)
    expect(enforceFraming({ 'Transfer-Encoding': undefined, 'content-length': '5' }, true, '5'))
      .to.deep.equal({ 'content-length': '5' })
  })
})

describe('Remote connections reuse', () => {
  let port, gateway, remote, close
  const agent = new http.Agent({ keepAlive: true })
  const requests = []

  before(async () => {
    remote = http.createServer((req, res) => {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        requests.push([req.method, req.url, body])
        res.end('ok')
      })
    })
    const service = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote), maxSockets: 1 })
    close = service.close
    const proxyOpts = { rewriteRequestHeaders: (req, headers) => ({ ...headers, ...req.headers }) }

    gateway = http.createServer((req, res) => {
      if (req.method !== 'POST') return service.proxy(req, res, req.url, proxyOpts)

      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        req.body = JSON.parse(body)
        service.proxy(req, res, req.url, proxyOpts)
      })
    })
    port = await listen(gateway)
  })

  beforeEach(() => { requests.length = 0 })

  after(async () => {
    agent.destroy()
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })

  it('a client can not desynchronize it using the content-length of a GET request', async () => {
    await send(port, { path: '/attacker', headers: { 'content-length': 40 }, body: 'x'.repeat(40), agent })
    const victim = await send(port, { path: '/victim', agent })

    expect(victim.status).to.equal(200)
    expect(requests).to.deep.equal([['GET', '/attacker', ''], ['GET', '/victim', '']])
  })

  it('a client can not desynchronize it using the content-length of a parsed payload', async () => {
    const body = '{ "a":' + ' '.repeat(40) + '1 }'
    await send(port, { method: 'POST', path: '/attacker', headers: { 'content-length': body.length }, body, agent })
    const victim = await send(port, { path: '/victim', agent })

    expect(victim.status).to.equal(200)
    expect(requests).to.deep.equal([['POST', '/attacker', '{"a":1}'], ['GET', '/victim', '']])
  })
})

describe('Stale keep-alive connections', () => {
  let port, gateway, remote, close
  let connections = 0
  let received = []
  // number of requests served by a connection before it is dropped
  let served = 1
  let delay = 0

  before(async () => {
    remote = net.createServer(socket => {
      let count = 0
      connections++
      socket.on('error', () => {})
      socket.on('data', chunk => {
        received.push(chunk.toString().split(' ')[0])
        if (++count > served) return setTimeout(() => socket.destroy(), delay)
        socket.write(OK)
      })
    })
    const service = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote) })
    close = service.close
    gateway = http.createServer((req, res) => service.proxy(req, res, req.url))
    port = await listen(gateway)
  })

  beforeEach(async () => {
    close()
    await new Promise(resolve => setImmediate(resolve))
    connections = 0
    received = []
    served = 1
    delay = 0
  })

  after(async () => {
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })

  it('should send safe requests again using another connection', async () => {
    for (const method of ['GET', 'GET', 'OPTIONS']) {
      expect((await send(port, { method })).status, method).to.equal(200)
    }

    expect(connections).to.be.above(1)
  })

  it('should not send again requests that are not safe', async () => {
    await send(port)
    const res = await send(port, { method: 'DELETE' })

    expect(res.status).to.equal(504)
    expect(received).to.deep.equal(['GET', 'DELETE'])
  })

  it('should not send again requests that the remote server was processing', async () => {
    await send(port)
    delay = 700
    const res = await send(port)

    expect(res.status).to.equal(504)
    expect(received).to.deep.equal(['GET', 'GET'])
  })

  it('should not send again requests aborted by close()', async () => {
    await send(port)
    delay = 300
    const pending = send(port)
    setTimeout(close, 50)

    expect((await pending).status).to.equal(504)
    expect(received).to.deep.equal(['GET', 'GET'])
  })

  it('should not send again requests failing on a new connection', async () => {
    served = 0
    const res = await send(port)

    expect(res.status).to.equal(504)
    expect(received).to.deep.equal(['GET'])
  })
})

describe('Custom payload streams ownership', () => {
  let port, gateway, remote, close, body, createBody
  let gone = false

  before(async () => {
    remote = http.createServer((req, res) => {
      req.resume()
      req.on('end', () => res.end('ok'))
    })
    const service = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote) })
    close = service.close
    gateway = http.createServer((req, res) => {
      req.resume()
      req.on('end', () => {
        req.body = body = createBody()
        if (gone) res.destroy()
        if (req.url === '/described') {
          res.setHeader('content-length', 100)
          res.setHeader('content-encoding', 'gzip')
        }
        try {
          service.proxy(req, res, req.url, {
            rewriteRequestHeaders: (req, headers) => {
              if (req.url === '/throws') throw new Error('hook')
              return req.url === '/invalid' ? { ...headers, 'x-a': '\n' } : headers
            }
          })
        } catch (err) {
          res.statusCode = 500
          res.end()
        }
      })
    })
    port = await listen(gateway)
  })

  after(async () => {
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })

  it('should destroy them when the request is rejected', async () => {
    createBody = () => new PassThrough()
    for (const path of ['/a/../b', '/invalid']) {
      const res = await send(port, { method: 'POST', path })

      expect(res.status, path).to.equal(400)
      expect(body.destroyed, path).to.equal(true)
    }
  })

  it('should destroy them when the client is already gone', async () => {
    gone = true
    await send(port, { method: 'POST' }).catch(() => {})
    gone = false

    expect(body.destroyed).to.equal(true)
  })

  it('should destroy them when rewriteRequestHeaders throws', async () => {
    createBody = () => new PassThrough()
    const res = await send(port, { method: 'POST', path: '/throws' })

    expect(res.status).to.equal(500)
    expect(body.destroyed).to.equal(true)
  })

  it('should not describe an error with the headers of a previous response', async () => {
    createBody = () => new PassThrough().destroy()
    const res = await send(port, { method: 'POST', path: '/described', agent: new http.Agent({ keepAlive: true, timeout: 100 }) })

    expect([res.status, res.body]).to.deep.equal([400, 'Bad Request'])
    expect(res.headers).to.include({ 'content-length': '11', connection: 'keep-alive' })
    expect(res.headers).to.not.have.any.keys('content-encoding', 'transfer-encoding')
  })

  it('should 400 instead of hanging when they were already destroyed', async () => {
    createBody = () => new PassThrough().destroy()
    const res = await send(port, { method: 'POST' })

    expect(res.status).to.equal(400)
  })

  it('should forward them otherwise', async () => {
    createBody = () => new PassThrough().end('payload')
    const res = await send(port, { method: 'POST' })

    expect([res.status, res.body]).to.deep.equal([200, 'ok'])
  })
})

describe('Client connections reuse', () => {
  let port, gateway, remote, close
  const remoteSockets = new Set()
  const aborted = []
  const terminated = []
  const closed = []

  before(async () => {
    remote = http.createServer((req, res) => {
      if (req.url === '/early') {
        // responds without reading the payload
        res.writeHead(401, { 'content-length': 2 })
        return res.end('no')
      }
      if (req.url === '/never') {
        res.on('close', () => aborted.push(req.url))
        return
      }
      if (req.url === '/big') {
        res.on('close', () => aborted.push(req.url))
        return res.end(Buffer.alloc(8 * 1024 * 1024))
      }
      res.setHeader('content-type', 'text/plain')
      setTimeout(() => res.end(req.method + req.url), req.url === '/slow' ? 50 : 0)
    })
    remote.on('connection', socket => {
      remoteSockets.add(socket)
      socket.on('close', () => remoteSockets.delete(socket))
    })
    const service = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote) })
    close = service.close
    gateway = http.createServer((req, res) => {
      const onClose = () => closed.push(req.url)
      res.on('close', onClose)
      service.proxy(req, res, req.url, {
        rewriteRequestHeaders: (req, headers) => req.url === '/merged' ? { ...req.headers, ...headers } : headers,
        onClientConnectionTerminated: () => terminated.push(req.url)
      })
    })
    port = await listen(gateway)
  })

  after(async () => {
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })

  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
  const pipeline = paths => {
    const socket = net.connect(port, '127.0.0.1')
    socket.on('error', () => {})
    socket.write(paths.map(path => `GET ${path} HTTP/1.1\r\nHost: a\r\n\r\n`).join(''))

    return socket
  }

  it('should respond to pipelined requests, in order', async () => {
    const socket = pipeline(['/slow', '/b', '/c'])
    let data = ''
    socket.on('data', chunk => { data += chunk })
    await sleep(200)
    socket.destroy()

    expect(data.match(/GET\/[a-z]+/g)).to.deep.equal(['GET/slow', 'GET/b', 'GET/c'])
  })

  it('should abort pipelined requests when the client goes away', async () => {
    const warnings = []
    const onWarning = warning => warnings.push(warning.message)
    process.on('warning', onWarning)
    // "/never" keeps the other ones waiting: with and without a remote response
    const socket = pipeline(['/never', '/big', ...Array(20).fill('/never')])
    await sleep(150)
    expect(aborted).to.deep.equal([])
    closed.length = 0
    socket.destroy()
    await sleep(150)
    process.removeListener('warning', onWarning)

    expect(aborted.filter(path => path === '/never').length).to.equal(21)
    expect(aborted.filter(path => path === '/big').length).to.equal(1)
    expect(terminated.length).to.equal(21)
    expect(closed.length, 'a single "close" event per response').to.equal(22)
    expect(warnings).to.deep.equal([])
  })

  it('should discard the payload not read by the remote server', async () => {
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 })
    const ports = new Set()
    agent.on('free', socket => ports.add(socket.localPort))
    for (let i = 0; i < 3; i++) {
      const res = await send(port, { method: 'POST', path: '/early', body: Buffer.alloc(16 * 1024 * 1024), agent })

      expect([res.status, res.body]).to.deep.equal([401, 'no'])
    }
    await sleep(50)
    agent.destroy()

    expect(ports.size).to.equal(1)
  })

  it('should support hooks returning the "trailer" header of the client', async () => {
    const before = remoteSockets.size
    const socket = net.connect(port, '127.0.0.1')
    let data = ''
    socket.on('data', chunk => { data += chunk })
    // the http client of Node.js refuses to send them
    socket.write('GET /merged HTTP/1.1\r\nHost: a\r\nTrailer: x\r\n\r\n')
    await sleep(50)
    socket.write('POST /merged HTTP/1.1\r\nHost: a\r\nTrailer: x\r\nContent-Length: 5\r\n\r\nhello')
    await sleep(100)
    socket.destroy()

    expect(data).to.include('GET/merged').and.to.include('POST/merged')
    expect(remoteSockets.size).to.be.at.most(before + 1)
  })

  it('should release the remote connection when such payload is never completed', async () => {
    const before = remoteSockets.size
    const socket = net.connect(port, '127.0.0.1')
    socket.on('error', () => {})
    socket.write('POST /early HTTP/1.1\r\nHost: a\r\nContent-Length: 100000000\r\n\r\n')
    socket.write(Buffer.alloc(8 * 1024 * 1024))
    await sleep(150)
    socket.destroy()
    await sleep(100)

    expect(remoteSockets.size).to.be.at.most(before)
  })
})

describe('Remote servers responding before the payload was received', () => {
  const SIZE = 8 * 1024 * 1024
  let port, gateway, remote, close, received, mode, client
  const sockets = []

  before(async () => {
    remote = net.createServer(socket => {
      received = 0
      sockets.push(socket)
      let responded = false
      socket.on('error', () => {})
      socket.on('data', chunk => {
        received += chunk.length
        if (!responded) {
          responded = true
          socket.write(OK)
          if (mode === 'close') socket.end()
          if (mode === 'stall') socket.pause()
        }
      })
    })
    const service = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote) })
    close = service.close
    gateway = http.createServer((req, res) => {
      client = req.socket
      service.proxy(req, res, req.url)
    })
    gateway.keepAliveTimeout = 10000
    port = await listen(gateway)
  })

  after(async () => {
    // the ones not reading don't notice that they were closed
    sockets.forEach(socket => socket.destroy())
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })

  const upload = async headers => {
    close() // a new remote connection each time
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 })
    const res = await send(port, { method: 'POST', body: Buffer.alloc(SIZE), headers, agent })
    expect(res.status).to.equal(200)
    const { bytesRead } = await new Promise(resolve => {
      const socket = client
      const timer = setInterval(() => {
        if (socket.bytesRead > SIZE || socket.destroyed) {
          clearInterval(timer)
          resolve(socket)
        }
      }, 10)
    })
    await new Promise(resolve => setTimeout(resolve, 50))
    const destroyed = client.destroyed
    agent.destroy()

    return { bytesRead, destroyed }
  }

  for (const headers of [{ 'content-length': SIZE }, { 'transfer-encoding': 'chunked' }]) {
    const [name] = Object.keys(headers)

    it(`should forward all of it (${name})`, async () => {
      mode = 'read'
      expect((await upload(headers)).destroyed).to.equal(false)
      expect(received).to.be.above(SIZE)
    })

    it(`should keep the client connection if the remote one is closed (${name})`, async () => {
      mode = 'close'
      expect((await upload(headers)).destroyed).to.equal(false)
      expect(received).to.be.below(SIZE)
    })

    it(`should discard it if the remote server stops reading (${name})`, async () => {
      mode = 'stall'
      expect((await upload(headers)).destroyed).to.equal(false)
      expect(received).to.be.below(SIZE)
    })
  }
})

describe('Payloads not matching the content-length', () => {
  it('should not reuse the remote connection', async () => {
    const connections = []
    const remote = net.createServer(socket => {
      const index = connections.push('') - 1
      socket.on('error', () => {})
      socket.on('data', chunk => {
        connections[index] += chunk
        if (/^GET/.test(chunk)) socket.write(OK)
      })
    })
    const { proxy, close } = fastProxy({ base: 'http://127.0.0.1:' + await listen(remote), maxSockets: 1 })
    const gateway = http.createServer((req, res) => {
      if (req.method === 'GET') return proxy(req, res, req.url)
      req.resume()
      req.on('end', () => {
        const [length, payload] = req.url === '/short' ? [10, 'short'] : [4, 'exceeds']
        req.body = new PassThrough().end(payload)
        proxy(req, res, req.url, { rewriteRequestHeaders: () => ({ 'content-length': length }) })
      })
    })
    const port = await listen(gateway)

    for (const path of ['/short', '/long']) {
      expect((await send(port, { method: 'POST', path })).status, path).to.equal(502)
      expect((await send(port, { path: '/victim' })).status, path).to.equal(200)
    }

    expect(connections.filter(data => /POST[^]*GET/.test(data))).to.deep.equal([])
    expect(connections.join()).to.not.include('exceeds')
    close()
    await new Promise(resolve => gateway.close(resolve))
    await new Promise(resolve => remote.close(resolve))
  })
})
