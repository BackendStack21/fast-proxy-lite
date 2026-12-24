# fast-proxy-lite
Node.js framework agnostic library that enables you to forward an http request to another HTTP server. 
Supported proxy protocols: HTTP, HTTPS

> This library was initially forked from `fast-proxy`: https://github.com/fastify/fast-proxy

`fast-proxy-lite` powers: https://www.npmjs.com/package/fast-gateway 🚀 
## Install
```
npm i fast-proxy-lite
```

## Usage
The following examples describe how to use `fast-proxy-lite` with `restana`:

Gateway:
```js
const { proxy, close } = require('fast-proxy-lite')({
  base: 'http://127.0.0.1:3000'
  // options
})
const gateway = require('restana')()

gateway.all('/service/*', function (req, res) {
  proxy(req, res, req.url, {})
})

gateway.start(8080)
```

Remote service:
```js
const service = require('restana')()
service.get('/service/hi', (req, res) => res.send('Hello World!'))

service.start(3000)
```

Using imports:
```ts
import fastProxy from 'fast-proxy-lite'

const { proxy, close } = fastProxy({
  base: 'http://127.0.0.1:3000'
})
```

## Benchmarks
Please see: https://github.com/jkyberneees/nodejs-proxy-benchmarks

## API

### Options
#### `base`
Set the base URL for all the forwarded requests.
> When `base` is set, requests can only be forwarded to its origin (protocol + host + port). The path of `base` is not a restriction, see [Request target validation](#request-target-validation).

#### cacheURLs
The number of parsed URLs that will be cached. Default: 100.
> Use value = `0` to disable the caching mechanism

#### requests.http and requests.https
Allows to optionally overwrite the internal `http` and `https` client implementation. Defaults: [`http`](https://nodejs.org/api/http.html#http_http) and [`https`](https://nodejs.org/api/https.html#https_https).

For example, this could be used to add support for following redirects, like so:

```js
...
  requests: {
    http: require('follow-redirects/http'),
    https: require('follow-redirects/https')
  }
...
```

#### keepAliveMsecs
Defaults to 1 minute, passed down to [`http.Agent`][http-agent] and
[`https.Agent`][https-agent] instances.

#### maxSockets
Defaults to 2048 sockets, passed down to [`http.Agent`][http-agent] and
[`https.Agent`][https-agent] instances.

#### rejectUnauthorized
Defaults to `true`, passed down to [`https.Agent`][https-agent] instances.
This needs to be set to `false` to reply from https servers with
self-signed certificates.

#### Extended configurations
Other supported configurations in https://nodejs.org/api/http.html#http_new_agent_options can also be part of the `opts` object.

For example, `timeout` defines the maximum time (in milliseconds) the remote server connection can stay idle while a request is in flight:
```js
const { proxy, close } = require('fast-proxy-lite')({
  base: 'http://127.0.0.1:3000',
  timeout: 30000
})
```
> There is no timeout by default: a remote server that never responds keeps the client request open. Setting `timeout` here, or per request using `opts.request.timeout`, is strongly recommended.

### close
Optional _"on `close` resource release"_ strategy. You can link this to your application shutdown hook as an example.

### proxy(originReq, originRes, source, [opts])
Enables you to forward an http request to another HTTP server.
```js
proxy(
  originReq,                          // http.IncomingMessage 
  originRes,                          // http.ServerResponse
  req.url,                            // String -> remote URL + path or path if base was set
  {}                                  // Options described below
)
```
#### opts

##### base
Optionally indicates the base URL for the current request proxy. When used, the global `base` config is overwriten.  

##### onResponse(req, res, stream)
Called when an http response is received from the source.
The default behavior is `pump(stream, res)`, which will be disabled if the
option is specified.

##### onClientConnectionTerminated(res, err, response)
Called when the client HTTP connection to the proxy server unexpectedly terminates before the downstream service response is sent.  
```js
// internal implementation
if (!res.socket || res.socket.destroyed || res.writableEnded) {
  return onClientConnectionTerminated(res, err, response)
}
```
- The request to the remote server is aborted as soon as the client connection is terminated. In such case `err.code` is `ECONNRESET` and `response` is `undefined`.
- If the remote server responded anyway, `response` is defined and `err` is `null`. The response stream is destroyed right after the callback returns, unless the callback starts consuming it.
- If the client connection was already terminated when `proxy` was invoked, nothing is sent to the remote server.

##### rewriteRequestHeaders(req, headers)
Called to rewrite the headers of the request, before them being sent to the downstream server. 
It must return the new headers object.
> When the remote server is `https:`, Node.js verifies its certificate using the `host` header. If you forward the original `host` of the client (`x-forwarded-host`), the client decides which host name is verified: set `request: { servername: 'remote.host.name' }` too.

##### rewriteHeaders(headers)
Called to rewrite the headers of the response, before them being copied
over to the outer response.
It must return the new headers object.

##### request
Extended options supported by `http[s].request` method (https://nodejs.org/api/http.html#http_http_request_options_callback)  
> The following options are dynamically assigned: `method, port, path, hostname, headers, agent`.  

##### queryString
Replaces the original querystring of the request with what is specified. Accepts a string or an object.
> If `source` has no querystring and this option is not set, the querystring of the original request (`req.url`) is forwarded.

## Behavior

### Request body
`GET` and `HEAD` requests are always forwarded without a payload. For any other method, the payload is taken from `req.body` when a body parser already consumed the request:

| `req.body` | Forwarded payload | Default `content-type` |
|---|---|---|
| `undefined` / `null` | the request stream | - |
| `Stream` | the given stream, using chunked transfer encoding | - |
| `string` | as is | `text/plain` |
| `Buffer` / typed array | as is | `application/octet-stream` |
| object, and the request `content-type` is `application/x-www-form-urlencoded` | URL encoded | `application/x-www-form-urlencoded` |
| anything else | JSON | `application/json` |

> An empty object (`{}`) on a request whose payload was not consumed is considered as "not parsed" (this is what `body-parser` assigns for content types it does not handle), the request stream is forwarded instead.

The `content-length`/`transfer-encoding` headers of the forwarded request are always (re)defined by the proxy, they are never copied blindly from the client request:
- A custom `Stream` is never framed using the `content-length` of the client request, as it does not describe it (e.g: a decompressed payload). If its length is known, `rewriteRequestHeaders` can replace `transfer-encoding` with `content-length` (the value of the client request is ignored).
- The same applies to the headers returned by `rewriteRequestHeaders` (e.g. `{ ...req.headers, ...headers }`): framing headers are removed if there is no payload, a wrong `content-length` is replaced with the actual one, and it is dropped if `transfer-encoding` is returned too. `trailer` is always removed.
- `content-encoding` is not forwarded when the payload was decoded by a body parser.

The payload is still forwarded after the remote server responds. If it stops reading it for 1 second, or closes the connection, the rest of the payload is read and discarded, so the client connection can be reused.

A payload stream that does not match its `content-length` (e.g: a middleware already read a part of it) fails with `502 Bad Gateway`, the remote connection is not reused.

Custom streams are destroyed if the request is rejected or fails. They are not used by `GET` and `HEAD` requests. A stream that was already destroyed is rejected with `400 Bad Request`.

A `req.body` that can't be serialized (cyclic structures, `BigInt` values...) is rejected with `400 Bad Request`.

### Headers
- Request: hop-by-hop headers (`connection`, `keep-alive`, `proxy-connection`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `http2-settings`) and `expect` are not forwarded. `host` is set to the remote host, the original value is forwarded as `x-forwarded-host`.
- Response: hop-by-hop headers (`connection`, `keep-alive`, `proxy-connection`, `proxy-authenticate`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `http2-settings`), the headers nominated by the remote `connection` header, and `host` are not forwarded.

> Protocol upgrades (e.g: WebSockets) are not supported.

### Request target validation
The request is rejected with `400 Bad Request`, and nothing is sent to the remote server, when:
- The `host` header is missing.
- The method is not upper case. HTTP/2 servers accept `delete` as a method, HTTP clients would send it as `DELETE`.
- The target URL can't be parsed, or its protocol is not `http:` or `https:`.
- `base` is set and the target resolves to a different origin.
- The target path starts with `//`, contains `.` or `..` segments (also in their `%2e` encoded form), backslashes or control characters, or the target starts/ends with a space. URL parsers rewrite those, the path sent to the remote server would be different than the one your router and access control logic have seen (e.g: `/public/../admin` matching a `/public/*` route, `//admin` not matching an `/admin` rule).
- The request can't be represented as a valid HTTP request (e.g: invalid header values returned by `rewriteRequestHeaders`).

`CONNECT` requests are rejected with `405 Method Not Allowed`.

> When `base` is not set, `source` must be an absolute URL and no origin restriction applies. Never build it from untrusted input.

> Anything else is forwarded as received: `/public/..;/admin`, `/public/..%2fadmin` or `/public//admin` are valid paths that reach the remote server untouched. If the remote server applies further normalization (matrix parameters, double decoding, slash merging...), access control has to take it into account.

### Errors
| Condition | Response |
|---|---|
| Remote server refused the connection (`ECONNREFUSED`) | `503 Service Unavailable` |
| Remote server timeout or connection reset (`ETIMEDOUT`, `ECONNRESET`) | `504 Gateway Timeout` |
| Any other failure, including invalid responses | `502 Bad Gateway` |
| `rewriteHeaders`, `onResponse` or `onClientConnectionTerminated` threw | `500 Internal Server Error` |

`GET`, `HEAD` and `OPTIONS` requests without a payload are sent again, once and through a new connection, when a reused keep-alive connection turns out to be closed by the remote server. Connections failing later than 500ms after the request was sent are not considered stale. This requires Node.js >= 12.16 (`request.reusedSocket`).

If the remote server fails after the response headers were sent to the client, the client connection (HTTP/2: the stream) is terminated so the response is not mistaken with a complete one.

Errors thrown by `rewriteHeaders`, `onResponse` and `onClientConnectionTerminated` can't be propagated to the caller, they are reported using [`process.emitWarning`](https://nodejs.org/api/process.html#processemitwarningwarning-options). Errors thrown by `rewriteRequestHeaders` are propagated to the caller of `proxy`.

## Related topics
- http-agent: https://nodejs.org/api/http.html#http_new_agent_options
- https-agent: https://nodejs.org/api/https.html#https_class_https_agent

## License
MIT
