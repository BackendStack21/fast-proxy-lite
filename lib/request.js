'use strict'

const http = require('http')
const https = require('https')
const eos = require('end-of-stream')

// A stale connection fails right away. Later failures are most likely caused by
// the request itself: sending it again would only add load to a failing server.
const STALE_SOCKET_WINDOW = 500

// time given to a remote server that already responded to read more payload
const UNREAD_PAYLOAD_TIMEOUT = 1000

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
          if (onResponseEnd) {
            res.once('end', onResponseEnd)
          }
          finish(null, { statusCode: res.statusCode, headers: res.headers, stream: res })
        })
        let onResponseEnd
        try {
          onResponseEnd = end(req, opts, finish)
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

  function end (req, { body, headers }, cb) {
    if (!body || typeof body === 'string' || Buffer.isBuffer(body)) {
      req.end(body)
    } else {
      const contentLength = headers['content-length']

      return sendPayload(body, req, contentLength === undefined ? undefined : Number(contentLength), cb)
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

/**
 * Pipes the payload stream to the remote request. Returns the function to be
 * called once the response is complete.
 *
 * "done" is invoked if the remote request fails.
 */
function sendPayload (body, req, contentLength, done) {
  const clientSocket = body.httpVersionMajor === 1 ? body.socket : undefined
  let remoteSocket
  let timer

  let responded = false
  // the payload was read, or it is being discarded
  let settled = false
  let failed = false
  let error
  let sent = 0

  const abort = err => {
    error = error || err
    destroy(req, err)
  }
  const onClientClose = () => abort()
  const discard = () => {
    if (settled) {
      return
    }
    settled = true
    if (typeof body.unpipe === 'function') {
      body.unpipe(req)
      body.resume()
    } else {
      body.destroy()
    }
  }

  // A payload that doesn't match the "content-length" would desynchronize the
  // remote connection, e.g: the payload was partially read by a middleware.
  if (contentLength !== undefined) {
    body.on('data', chunk => {
      sent += Buffer.byteLength(chunk)
      if (sent > contentLength && !settled) {
        discard()
        abort(createError('Payload exceeds the content-length', 'ERR_CONTENT_LENGTH_MISMATCH'))
      }
    })
  }

  eos(body, { writable: false }, err => {
    if (err) {
      settled = true
      if (typeof body.destroy === 'function') {
        body.destroy()
      }
      abort(err)
    } else if (settled) {
      // discarded
      abort()
    } else {
      settled = true
      if (contentLength !== undefined && sent < contentLength) {
        body.unpipe(req)
        abort(createError('Payload is shorter than the content-length', 'ERR_CONTENT_LENGTH_MISMATCH'))
      }
    }
  })

  eos(req, { readable: false }, err => {
    clearInterval(timer)
    if (remoteSocket) {
      remoteSocket.removeListener('drain', onDrain)
    }
    if (clientSocket) {
      clientSocket.removeListener('close', onClientClose)
    }
    if (!err || failed) {
      return
    }
    failed = true

    if (responded) {
      // the client got its response, its connection can still be used
      discard()
    } else {
      if (!settled && typeof body.destroy === 'function') {
        settled = true
        body.destroy()
      }
      done(error || err)
    }
  })

  let drained = false
  const onDrain = () => {
    drained = true
    req.emit('drain')
  }

  body.pipe(req)

  // The http client stops handling "drain" events and timeouts once the
  // response is complete, even if the payload is not: it would never be read,
  // stalling the client connection.
  return () => {
    if (settled || failed || responded) {
      return
    }
    responded = true

    remoteSocket = req.socket
    if (!remoteSocket || typeof remoteSocket.on !== 'function') {
      return discard()
    }
    if (clientSocket) {
      // not emitted by a request already responded to
      clientSocket.once('close', onClientClose)
    }

    // the remote server can still be interested in the payload
    remoteSocket.on('drain', onDrain)
    if (!remoteSocket.writableLength) {
      onDrain()
    }
    timer = setInterval(() => {
      if (!drained && remoteSocket.writableLength > 0) {
        clearInterval(timer)
        discard()
      }
      drained = false
    }, UNREAD_PAYLOAD_TIMEOUT)
    timer.unref()
  }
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
