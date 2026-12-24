'use strict'

const FORM_URLENCODED = 'application/x-www-form-urlencoded'

// Maximum nesting honoured when serializing a parsed body back to
// application/x-www-form-urlencoded. Guards against cyclic structures.
const FORM_MAX_DEPTH = 16

// Matches request paths that the WHATWG URL parser would silently rewrite into
// a different hierarchy than the one the caller (router, ACL middleware...)
// has seen:
//  - "\" is treated as "/" for http(s) URLs
//  - TAB, LF and CR are removed from anywhere in the input, any other control
//    character is not allowed in a request target either
//  - "." and ".." segments (also "%2e" encoded, case-insensitive) are resolved
// Forwarding the rewritten path would allow escaping a route prefix
// (e.g. "/public/../admin" matching a "/public/*" route but reaching "/admin").
// eslint-disable-next-line no-control-regex
const UNSAFE_PATH = /[\\\x00-\x1f\x7f]|(?:^|\/)(?:\.|%2[eE]){1,2}(?:\/|$)/

const DIGITS_ONLY = /^\d+$/

let lastBase = null
let lastBaseOrigin = null

function getBaseOrigin (reqBase) {
  if (reqBase !== lastBase) {
    lastBaseOrigin = new URL(reqBase).origin
    lastBase = reqBase
  }

  return lastBaseOrigin
}

function populateHeaders (headers, body, contentType) {
  headers['content-length'] = Buffer.byteLength(body)

  // only populate content-type if not present
  if (!headers['content-type']) {
    headers['content-type'] = contentType
  }
}

/**
 * Builds the headers to be sent to the remote server from the incoming
 * request headers. A new object is always returned.
 *
 * The following headers are never forwarded:
 *  - HTTP/2 pseudo headers
 *  - hop-by-hop headers (RFC 9110 §7.6.1). Forwarding "upgrade"/"connection"
 *    lets a client switch the upstream connection to a protocol the proxy
 *    does not relay, "connection: close" defeats upstream connection reuse.
 *  - "expect": the expectation was already handled by the incoming server
 *  - message framing headers ("content-length", "transfer-encoding"): framing
 *    of the upstream request is decided by the proxy, never by the client.
 *    Forwarding both, or none for a request with a body, enables HTTP request
 *    smuggling.
 *
 * Headers nominated by the client "Connection" header are intentionally NOT
 * removed: honouring them would allow a client to strip headers that were
 * added by trusted middlewares (auth context, x-forwarded-*...).
 */
function buildRequestHeaders (reqHeaders) {
  const dest = {}
  const keys = Object.keys(reqHeaders)

  let key
  let name
  let i
  for (i = 0; i < keys.length; i++) {
    key = keys[i]
    if (key.charCodeAt(0) === 58) { // fast path for indexOf(':') === 0
      continue
    }

    name = key.toLowerCase()
    switch (name) {
      case 'connection':
      case 'keep-alive':
      case 'proxy-connection':
      case 'proxy-authorization':
      case 'te':
      case 'trailer':
      case 'transfer-encoding':
      case 'upgrade':
      case 'http2-settings':
      case 'expect':
      case 'content-length':
        break
      default:
        dest[name] = reqHeaders[key]
        break
    }
  }

  return dest
}

/**
 * Applies the message framing decided by the proxy to the request headers
 * returned by a "rewriteRequestHeaders" hook. A new object is returned.
 *
 *  - no payload: no framing headers
 *  - payload of a known length: "content-length" is always the actual one,
 *    streams are chunked if the hook removed it
 *  - payload of an unknown length: the hook can provide a valid
 *    "content-length", it is chunked otherwise. The one of the client request
 *    does not describe this payload.
 *  - "transfer-encoding" takes precedence, both must never be sent. "chunked"
 *    is the only coding the http client applies.
 *
 * @param {object} headers
 * @param {boolean} streaming whether the payload is a stream
 * @param {string|number|undefined} contentLength actual payload length, if known
 * @param {string|undefined} clientContentLength "content-length" of the client request
 */
function enforceFraming (headers, streaming, contentLength, clientContentLength) {
  const dest = {}
  if (Array.isArray(headers)) {
    headers = fromRawHeaders(headers)
  }
  const keys = Object.keys(headers)

  let chunked = false
  let hookContentLength
  let name
  for (let i = 0; i < keys.length; i++) {
    name = keys[i].toLowerCase()
    if (name === 'transfer-encoding') {
      chunked = chunked || (headers[keys[i]] !== undefined && headers[keys[i]] !== null)
    } else if (name === 'trailer') {
      // trailers are not forwarded. The http client throws asynchronously when
      // they are announced by requests that are not chunked.
    } else if (name === 'content-length') {
      hookContentLength = headers[keys[i]]
    } else {
      dest[keys[i]] = headers[keys[i]]
    }
  }

  if (!streaming && contentLength === undefined) {
    return dest
  }

  if (streaming && contentLength === undefined && isValidContentLength(String(hookContentLength)) &&
    String(hookContentLength) !== clientContentLength) {
    contentLength = hookContentLength
  }
  if (chunked || contentLength === undefined || (streaming && hookContentLength === undefined)) {
    dest['transfer-encoding'] = 'chunked'
  } else {
    dest['content-length'] = contentLength
  }

  return dest
}

// [name, value, name, value...] or [[name, value]...], also supported by the
// http client
function fromRawHeaders (headers) {
  const pairs = Array.isArray(headers[0]) ? [].concat(...headers) : headers
  const dest = {}
  for (let i = 0; i < pairs.length; i += 2) {
    const name = pairs[i]
    dest[name] = dest[name] === undefined ? pairs[i + 1] : [].concat(dest[name], pairs[i + 1])
  }

  return dest
}

function copyHeaders (headers, res) {
  const headersKeys = Object.keys(headers)

  let header
  let value
  let i
  for (i = 0; i < headersKeys.length; i++) {
    header = headersKeys[i]
    if (header.charCodeAt(0) !== 58) { // fast path for indexOf(':') === 0
      value = headers[header]
      if (value !== undefined && value !== null) {
        res.setHeader(header, value)
      }
    }
  }
}

/**
 * Removes from the remote response all the headers that are only meaningful
 * for the proxy <-> remote connection (RFC 9110 §7.6.1), including the ones
 * nominated by the remote "Connection" header.
 */
function stripHttp1ConnectionHeaders (headers) {
  const headersKeys = Object.keys(headers)
  const dest = {}

  let connection
  let key
  let header
  let i
  for (i = 0; i < headersKeys.length; i++) {
    key = headersKeys[i]
    header = key.toLowerCase()

    switch (header) {
      case 'connection':
        connection = headers[key]
        break
      case 'upgrade':
      case 'http2-settings':
      case 'te':
      case 'trailer':
      case 'transfer-encoding':
      case 'proxy-connection':
      case 'proxy-authenticate':
      case 'keep-alive':
      case 'host':
        break
      default:
        dest[header] = headers[key]
        break
    }
  }

  if (connection !== undefined && connection !== 'keep-alive' && connection !== 'close') {
    removeConnectionTokens(dest, connection)
  }

  return dest
}

function removeConnectionTokens (dest, connection) {
  const tokens = String(connection).split(',')

  let token
  let i
  for (i = 0; i < tokens.length; i++) {
    token = tokens[i].trim().toLowerCase()
    if (token.length > 0 && token in dest) {
      delete dest[token]
    }
  }
}

function isValidContentLength (value) {
  return typeof value === 'string' && DIGITS_ONLY.test(value)
}

function isFormUrlEncoded (contentType) {
  if (contentType === FORM_URLENCODED) {
    return true
  }
  if (typeof contentType !== 'string') {
    return false
  }

  // media type parameters, e.g: "application/x-www-form-urlencoded; charset=UTF-8"
  const paramsIndex = contentType.indexOf(';')
  const mediaType = paramsIndex === -1 ? contentType : contentType.slice(0, paramsIndex)

  return mediaType.trim().toLowerCase() === FORM_URLENCODED
}

function isEmptyPlainObject (value) {
  const proto = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) {
    return false
  }

  // eslint-disable-next-line no-unreachable-loop
  for (const key in value) { // eslint-disable-line no-unused-vars
    return false
  }

  return true
}

/**
 * Serializes an already parsed body back to application/x-www-form-urlencoded.
 * Arrays are sent as repeated keys ("a=1&a=2") and nested objects using the
 * bracket notation ("a[b]=1"), which is what "qs"/"body-parser" understand.
 */
function toFormUrlEncoded (body) {
  const params = new URLSearchParams()
  const keys = Object.keys(body)

  for (let i = 0; i < keys.length; i++) {
    appendFormValue(params, keys[i], body[keys[i]], 0)
  }

  return params.toString()
}

function appendFormValue (params, key, value, depth) {
  if (value === undefined || value === null) {
    params.append(key, '')
  } else if (value instanceof Date) {
    params.append(key, value.toISOString())
  } else if (typeof value !== 'object' || depth >= FORM_MAX_DEPTH) {
    params.append(key, String(value))
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (value[i] !== null && typeof value[i] === 'object') {
        appendFormValue(params, key + '[' + i + ']', value[i], depth + 1)
      } else {
        appendFormValue(params, key, value[i], depth + 1)
      }
    }
  } else {
    const keys = Object.keys(value)
    for (let i = 0; i < keys.length; i++) {
      appendFormValue(params, key + '[' + keys[i] + ']', value[keys[i]], depth + 1)
    }
  }
}

function buildURL (source = '', reqBase) {
  if (typeof source !== 'string') {
    throw new TypeError('The proxy source must be a string')
  }

  // only the path is inspected, query string and fragment are free-form
  let pathEnd = source.indexOf('?')
  const hashIndex = source.indexOf('#')
  if (hashIndex !== -1 && (pathEnd === -1 || hashIndex < pathEnd)) {
    pathEnd = hashIndex
  }
  if (UNSAFE_PATH.test(pathEnd === -1 ? source : source.slice(0, pathEnd))) {
    throw new Error('Unsafe path: dot segments, backslashes and control characters are not allowed')
  }

  // leading and trailing spaces are removed by the URL parser, a trailing
  // ".. " would be resolved as a dot segment
  if (source.charCodeAt(0) === 32 || source.charCodeAt(source.length - 1) === 32) {
    throw new Error('Unsafe path: leading and trailing spaces are not allowed')
  }

  // Sources starting with "//" are network-path references: the URL parser
  // reads the first segment as the host (SSRF). Collapsing the slashes would
  // forward a path different than the one seen by the caller ("//admin" does
  // not match an "/admin" access control rule, but would reach "/admin").
  // issue ref: https://github.com/fastify/fast-proxy/issues/42, https://github.com/fastify/fast-proxy/issues/76
  if (source.charCodeAt(0) === 47 && source.charCodeAt(1) === 47) {
    throw new Error('Unsafe path: multiple leading slashes are not allowed')
  }

  const url = new URL(source, reqBase)

  // only protocols the proxy is able to speak are allowed
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Unsupported protocol')
  }

  // SSRF prevention: validate that the resolved URL stays within the
  // configured base origin. Absolute-form HTTP requests (RFC 7230 §5.3.2)
  // set req.url to the full URL, which bypasses base via the URL constructor.
  if (reqBase && url.origin !== getBaseOrigin(reqBase)) {
    throw new Error('SSRF prevention: source resolves to an origin different than the base origin')
  }

  return url
}

module.exports = {
  buildRequestHeaders,
  enforceFraming,
  copyHeaders,
  stripHttp1ConnectionHeaders,
  isValidContentLength,
  isFormUrlEncoded,
  isEmptyPlainObject,
  toFormUrlEncoded,
  buildURL,
  populateHeaders
}
