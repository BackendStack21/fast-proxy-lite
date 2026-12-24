'use strict'

const http = require('http')
const https = require('https')
const pump = require('pump')

// A stale connection fails right away. Later failures are most likely caused by
// the request itself: sending it again would only add load to a failing server.
const STALE_SOCKET_WINDOW = 500

function buildRequest (opts) {
  const requests = {
    'http:': opts.requests && opts.requests.http ? opts.requests.http : http,
    'https:': opts.requests && opts.requests.https ? opts.requests.https : https
  }

  const agents = {
    'http:': new http.Agent(agentOption(opts)),
    'https:': new https.Agent(agentOption(opts))
  }

  // requests are sent again using a new connection, others can be stale too
  const retryAgents = {
    'http:': new http.Agent({ ...agentOption(opts), keepAlive: false }),
    'https:': new https.Agent({ ...agentOption(opts), keepAlive: false })
  }
  let closeCount = 0

  return {
    request: handleHttp1Req(requests, agents),
    close: () => {
      closeCount++
      for (const protocol of ['http:', 'https:']) {
        agents[protocol].destroy()
        retryAgents[protocol].destroy()
      }
    }
  }

  /**
   * Sends the request to the remote server.
   * "done" is guaranteed to be invoked at most once: either with the error
   * that prevented a response from being received, or with the response.
   * Returns a function that aborts the request.
   */
  function handleHttp1Req (requests, agents) {
    return (opts, done) => {
      const url = opts.url
      let settled = false

      const finish = (err, response) => {
        if (settled) {
          return
        }
        settled = true
        done(err, response)
      }
      const onProtocolSwitch = (res, socket) => {
        // the connection can't be reused
        socket.destroy()
        finish(createError('Unexpected protocol switch from remote server', 'ERR_UNEXPECTED_PROTOCOL_SWITCH'))
      }

      const send = agents => {
        const sentAt = Date.now()
        const sentCloseCount = closeCount
        const req = requests[url.protocol].request({
          ...opts.request,
          method: opts.method,
          port: url.port,
          path: url.pathname + opts.qs,
          hostname: url.hostname,
          headers: opts.headers,
          agent: agents[url.protocol]
        })
        current = req
        // this listener must remain attached for the whole request lifecycle,
        // errors raised after a response was received are reported by the
        // response stream itself
        req.on('error', err => {
          if (!settled && closeCount === sentCloseCount && current === req && agents !== retryAgents &&
            Date.now() - sentAt < STALE_SOCKET_WINDOW && isStaleSocketError(req, opts, err)) {
            send(retryAgents)
          } else if (current === req) {
            finish(err)
          }
        })
        req.on('timeout', () => destroy(req, createError('Remote server timeout', 'ETIMEDOUT')))
        // protocol switching and tunnels are not supported, without these
        // listeners the request would never be settled
        req.on('upgrade', onProtocolSwitch)
        req.on('connect', onProtocolSwitch)
        req.on('response', res => {
          if (settled) {
            // nobody is going to consume this response
            res.destroy()

            return
          }
          res.once('end', () => releaseBody(opts.body, req))
          finish(null, { statusCode: res.statusCode, headers: res.headers, stream: res })
        })
        try {
          end(req, opts.body, finish)
        } catch (err) {
          // headers that can't be sent, the connection would never be released
          settled = true
          destroy(req)

          throw err
        }
      }

      let current
      send(agents)

      return err => {
        finish(err)
        destroy(current, err)
      }
    }
  }

  function agentOption (opts) {
    // "base", "cacheURLs" and "requests" are not agent/socket options
    const { base, cacheURLs, requests, ...agentOpts } = opts

    return {
      keepAlive: true,
      keepAliveMsecs: 60 * 1000, // 1 minute
      maxSockets: 2048,
      maxFreeSockets: 2048,
      ...agentOpts
    }
  }

  function end (req, body, cb) {
    if (!body || typeof body === 'string' || Buffer.isBuffer(body)) {
      req.end(body)
    } else {
      pump(body, req, err => {
        if (err) cb(err)
      })
    }
  }
}

// A remote server is free to close an idle keep-alive connection at the very
// same time a request is sent through it. The request is then sent again, as
// long as it is safe and can be replayed (RFC 9110 §9.2.2).
function isStaleSocketError (req, opts, err) {
  return req.reusedSocket === true &&
    (err.code === 'ECONNRESET' || err.code === 'EPIPE') &&
    !opts.body &&
    (opts.method === 'GET' || opts.method === 'HEAD' || opts.method === 'OPTIONS')
}

// The remote server can respond without reading the whole payload. The http
// client stops handling "drain" events and timeouts once the response is
// complete: the rest of the payload would never be read, stalling the client
// connection. It is discarded instead.
function releaseBody (body, req) {
  if (!body || typeof body.unpipe !== 'function' || body.readableEnded === true || body.destroyed) {
    return
  }

  // destroying the remote request earlier would also destroy the payload
  // stream, that is the client connection
  const socket = body.httpVersionMajor === 1 ? body.socket : undefined
  const release = () => {
    if (socket) {
      socket.removeListener('close', release)
    }
    destroy(req)
  }
  body.once('end', release)
  body.once('close', release)
  if (socket) {
    // Node.js does not emit "close" on a request already responded to
    socket.once('close', release)
  }
  body.unpipe(req)
  body.resume()
}

function createError (message, code) {
  const err = new Error(message)
  err.code = code

  return err
}

function destroy (req, err) {
  if (typeof req.destroy === 'function') {
    req.destroy(err)
  } else {
    req.abort()
  }
}

module.exports = buildRequest
module.exports.createError = createError
