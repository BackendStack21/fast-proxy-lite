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
    res.on('end', () => resolve({ status: res.statusCode, body: data }))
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

  before(async () => {
    remote = net.createServer(socket => {
      let count = 0
      connections++
      socket.on('error', () => {})
      socket.on('data', chunk => {
        received.push(chunk.toString().split(' ')[0])
        if (++count > served) return socket.destroy()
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
        service.proxy(req, res, req.url, {
          rewriteRequestHeaders: (req, headers) => req.url === '/invalid' ? { ...headers, 'x-a': '\n' } : headers
        })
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

  it('should 400 instead of hanging when they were already destroyed', async () => {
    createBody = () => new PassThrough().destroy()
    const res = await send(port, { method: 'POST' })

    expect(res.status).to.equal(400)
  })

  it('should forward them otherwise', async () => {
    createBody = () => new PassThrough().end('payload')
    const res = await send(port, { method: 'POST' })

    expect(res).to.deep.equal({ status: 200, body: 'ok' })
  })
})
