package ss_carrier

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/socks"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/randutil"
	pool "github.com/libp2p/go-buffer-pool"
)

type conn struct {
	*net.TCPConn
	accessAddr   *transport.SocketAddr
	preSharedKey []byte

	clientSalt  []byte
	saltSize    int
	aeadWriter  cipher.AEAD
	nonceWriter []byte

	aeadReader   cipher.AEAD
	nonceReader  []byte
	readerBuf    []byte
	aeadOverhead int

	isClient                  bool
	hasReadServerFirstPayload bool
	hasWriteFirstPayload      bool
	clientWriteOnce           sync.Once
	// firstWriteErr is the error from the write of the first request. If the
	// write from firstWriteTimer fails, the next write still reports this
	// error.
	firstWriteErr error
	// Write the first request after firstWriteTimer expires, because in some
	// server-speaks-first protocols, clients read first and do not send data
	// immediately.
	firstWriteTimer    *time.Timer
	serverSideSaltPool *saltPool[string]
}

var _ net.Conn = (*conn)(nil)
var _ io.ReaderFrom = (*conn)(nil)
var _ io.WriterTo = (*conn)(nil)
var _ ioutil.CloseWriter = (*conn)(nil)

func newClientConn(tcpConn *net.TCPConn, accessAddr *transport.SocketAddr,
	preSharedKey []byte, salt []byte, aeadOverhead int) *conn {
	c := &conn{TCPConn: tcpConn, accessAddr: accessAddr,
		preSharedKey: preSharedKey, clientSalt: salt, saltSize: len(salt), aeadOverhead: aeadOverhead,
		isClient: true}
	c.firstWriteTimer = time.AfterFunc(netutil.FirstWriteDelay, func() {
		written, err := c.writeOptionalPayloadOnce(nil)
		if written && err != nil {
			_ = c.TCPConn.Close()
		}
	})
	return c
}

func newServerConn(tcpConn *net.TCPConn, preSharedKey []byte, aeadOverhead int, serverSideSaltPool *saltPool[string]) *conn {
	// The salt has the same length as the pre-shared key.
	return &conn{TCPConn: tcpConn, preSharedKey: preSharedKey, saltSize: len(preSharedKey), aeadOverhead: aeadOverhead,
		isClient: false, serverSideSaltPool: serverSideSaltPool}
}

const (
	maxPaddingLen = 900
	// A payload chunk can have up to 0xFFFF (65,535) bytes of unencrypted
	// payload.
	// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#312-format
	maxChunkSize           = 65535
	clientStreamHeaderType = 0
	serverStreamHeaderType = 1

	lenFieldSize          = 2
	typeWithTimestampSize = 1 + 8
	reqFixedLenHeaderSize = typeWithTimestampSize + lenFieldSize
)

/*
https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#312-format
Request stream
+--------+------------------------+---------------------------+------------------------+---------------------------+---+
|  salt  | encrypted header chunk |  encrypted header chunk   | encrypted length chunk |  encrypted payload chunk  |...|
+--------+------------------------+---------------------------+------------------------+---------------------------+---+
| 16/32B |   11B + 16B AEAD tag   | variable length + 16B tag |  2B length + 16B tag   | variable length + 16B tag |...|
+--------+------------------------+---------------------------+------------------------+---------------------------+---+

Response stream
+--------+------------------------+---------------------------+------------------------+---------------------------+---+
|  salt  | encrypted header chunk |  encrypted payload chunk  | encrypted length chunk |  encrypted payload chunk  |...|
+--------+------------------------+---------------------------+------------------------+---------------------------+---+
| 16/32B | 27/43B + 16B AEAD tag  | variable length + 16B tag |  2B length + 16B tag   | variable length + 16B tag |...|
+--------+------------------------+---------------------------+------------------------+---------------------------+---+

+----------------+
|  length chunk  |
+----------------+
| u16 big-endian |
+----------------+

+---------------+
| payload chunk |
+---------------+
|   variable    |
+---------------+
*/

func (c *conn) Write(p []byte) (n int, err error) {
	count, err := c.ReadFrom(bytes.NewReader(p))
	return int(count), err
}

func (c *conn) writeOptionalPayloadOnce(payload []byte) (written bool, err error) {
	c.clientWriteOnce.Do(func() {
		written = true
		c.firstWriteErr = c.writeClientFirstPayload(payload)
	})
	return written, c.firstWriteErr
}

func (c *conn) writeClientFirstPayload(payload []byte) error {
	paddingLen := 0
	if len(payload) == 0 {
		// In a request header, either initial payload or padding MUST be
		// present. When making a request header, if payload is not available,
		// add non-zero random length padding.
		// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#313-detection-prevention
		paddingLen = rand.N(maxPaddingLen) + 1
	}
	reqVarLenHeaderLen := socks.SOCKSLikeAddrSizeInBytes(c.accessAddr) + lenFieldSize + paddingLen + len(payload)
	reqVarLenHeaderEncryptedStart := c.saltSize + reqFixedLenHeaderSize + c.aeadOverhead
	reqHeaderEncryptedBs := pool.Get(reqVarLenHeaderEncryptedStart + reqVarLenHeaderLen + c.aeadOverhead)
	defer pool.Put(reqHeaderEncryptedBs)

	copy(reqHeaderEncryptedBs, c.clientSalt)
	reqFixedLenHeaderBs := c.putFixedLenHeader(reqHeaderEncryptedBs[c.saltSize:], reqVarLenHeaderLen)

	// Request variable-length header
	// +------+----------+-------+----------------+----------+-----------------+
	// | ATYP |  address |  port | padding length |  padding | initial payload |
	// +------+----------+-------+----------------+----------+-----------------+
	// |  1B  | variable | u16be |     u16be      | variable |    variable     |
	// +------+----------+-------+----------------+----------+-----------------+
	reqVarLenHeaderBs := reqHeaderEncryptedBs[reqVarLenHeaderEncryptedStart:]
	reqVarLenHeaderBuf := bytes.NewBuffer(reqVarLenHeaderBs[:0])
	socks.WriteSOCKSLikeAddr(reqVarLenHeaderBuf, c.accessAddr)
	reqVarLenHeaderBuf.Write(binary.BigEndian.AppendUint16(reqVarLenHeaderBuf.AvailableBuffer(), uint16(paddingLen)))
	padding := reqVarLenHeaderBuf.AvailableBuffer()[:paddingLen]
	randutil.Read(padding)
	reqVarLenHeaderBuf.Write(padding)
	reqVarLenHeaderBuf.Write(payload)

	clientAEAD, err := aeadCipher(c.preSharedKey, c.clientSalt)
	if err != nil {
		return err
	}
	c.setAEADWriter(clientAEAD)
	c.encryptInPlace(reqFixedLenHeaderBs)
	c.encryptInPlace(reqVarLenHeaderBuf.Bytes())

	_, err = c.TCPConn.Write(reqHeaderEncryptedBs)
	return errors.WithStack(err)
}

/*
First response stream
+--------+------------------------+---------------------------+
|  salt  | encrypted header chunk |  encrypted payload chunk  |
+--------+------------------------+---------------------------+
| 16/32B |    27/43B + 16B tag    | variable length + 16B tag |
+--------+------------------------+---------------------------+
*/
func (c *conn) writeServerFirstPayload(payload []byte) error {
	respPayloadEncryptedStart := c.saltSize + reqFixedLenHeaderSize + c.saltSize + c.aeadOverhead
	respEncryptedBs := pool.Get(respPayloadEncryptedStart + len(payload) + c.aeadOverhead)
	defer pool.Put(respEncryptedBs)

	serverSalt := generateSalt(c.preSharedKey)
	copy(respEncryptedBs, serverSalt)
	respFixedLenHeaderBs := c.putFixedLenHeader(respEncryptedBs[c.saltSize:], len(payload))
	respPayloadBs := respEncryptedBs[respPayloadEncryptedStart : respPayloadEncryptedStart+len(payload)]
	copy(respPayloadBs, payload)

	serverAEAD, err := aeadCipher(c.preSharedKey, serverSalt)
	if err != nil {
		return err
	}
	c.setAEADWriter(serverAEAD)
	c.encryptInPlace(respFixedLenHeaderBs)
	c.encryptInPlace(respPayloadBs)

	_, err = c.TCPConn.Write(respEncryptedBs)
	return err
}

func (c *conn) Read(p []byte) (n int, err error) {
	// Return early, because a zero-length read must not read the next chunk.
	if len(p) == 0 {
		return 0, nil
	}
	n, err = c.readOrWriteTo(p, nil)
	// Callers such as io.ReadAll accept only a bare io.EOF as the end.
	if errors.IsIoEOF(err) {
		err = io.EOF
	}
	return n, err
}

func (c *conn) readOrWriteTo(b []byte, w io.Writer) (n int, err error) {
	if c.isClient && !c.hasReadServerFirstPayload {
		c.hasReadServerFirstPayload = true
		return c.readServerFirstPayload(b, w)
	}

	if len(c.readerBuf) != 0 {
		if w != nil {
			n, err = w.Write(c.readerBuf)
		} else {
			n = copy(b, c.readerBuf)
		}
		c.readerBuf = c.readerBuf[n:]
		return n, errors.WithStack(err)
	}

	// Stream chunk
	// +------------------------+---------------------------+
	// | encrypted length chunk |  encrypted payload chunk  |
	// +------------------------+---------------------------+
	// |   2B + 16B AEAD tag    | variable length + 16B tag |
	// +------------------------+---------------------------+
	payloadLenEncryptedBs, err := ioutil.ReadN(c.TCPConn, lenFieldSize+c.aeadOverhead)
	if err != nil {
		return 0, err
	}
	err = c.decryptInPlace(payloadLenEncryptedBs)
	if err != nil {
		return 0, err
	}
	payloadLen := int(binary.BigEndian.Uint16(payloadLenEncryptedBs))
	return c.copyReadPayloadEncrypted(b, w, payloadLen)
}

func (c *conn) readServerFirstPayload(b []byte, w io.Writer) (int, error) {
	respSaltWithFixedLenHeaderEncryptedBs := pool.Get(c.saltSize + reqFixedLenHeaderSize + c.saltSize + c.aeadOverhead)
	defer pool.Put(respSaltWithFixedLenHeaderEncryptedBs)
	err := ioutil.ReadOnceExpectFull(c.TCPConn, respSaltWithFixedLenHeaderEncryptedBs)
	if err != nil {
		return 0, err
	}

	serverAEAD, err := aeadCipher(c.preSharedKey, respSaltWithFixedLenHeaderEncryptedBs[:c.saltSize])
	if err != nil {
		return 0, err
	}
	c.setAEADReader(serverAEAD)

	respFixedLenHeaderEncryptedBs := respSaltWithFixedLenHeaderEncryptedBs[c.saltSize:]
	err = c.decryptInPlace(respFixedLenHeaderEncryptedBs)
	if err != nil {
		return 0, err
	}
	respPayloadLen, err := c.validateFixedLenHeader(respFixedLenHeaderEncryptedBs)
	if err != nil {
		return 0, err
	}
	return c.copyReadPayloadEncrypted(b, w, respPayloadLen)
}

func (c *conn) readClientFirstPayload() (err error) {
	defer func() {
		if err != nil {
			// To consistently send RST even when the received buffer is empty,
			// set 'SO_LINGER' to true with a zero timeout, then close the
			// socket.
			// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#313-detection-prevention
			lingerErr := c.TCPConn.SetLinger(0)
			if lingerErr != nil {
				log.WarnWithError("fail to set SO_LINGER", lingerErr)
			}
		}
	}()
	reqSaltWithFixedLenHeaderEncryptedBs := pool.Get(c.saltSize + reqFixedLenHeaderSize + c.aeadOverhead)
	defer pool.Put(reqSaltWithFixedLenHeaderEncryptedBs)
	err = ioutil.ReadOnceExpectFull(c.TCPConn, reqSaltWithFixedLenHeaderEncryptedBs)
	if err != nil {
		return err
	}

	// Copy the salt out of the pooled buffer, because later code uses the salt.
	c.clientSalt = bytes.Clone(reqSaltWithFixedLenHeaderEncryptedBs[:c.saltSize])
	clientAEAD, err := aeadCipher(c.preSharedKey, c.clientSalt)
	if err != nil {
		return err
	}
	c.setAEADReader(clientAEAD)

	reqFixedLenHeaderEncryptedBs := reqSaltWithFixedLenHeaderEncryptedBs[c.saltSize:]
	err = c.decryptInPlace(reqFixedLenHeaderEncryptedBs)
	if err != nil {
		return err
	}
	reqVarLenHeaderLen, err := c.validateFixedLenHeader(reqFixedLenHeaderEncryptedBs)
	if err != nil {
		return err
	}
	// Check the salt last, after the header authentication and the timestamp
	// check.
	if !c.serverSideSaltPool.addIfAbsent(string(c.clientSalt)) {
		return errors.New("replay detected due to repeated salt found")
	}

	reqVarLenHeaderEncryptedBs := pool.Get(reqVarLenHeaderLen + c.aeadOverhead)
	defer pool.Put(reqVarLenHeaderEncryptedBs)
	err = ioutil.ReadFull(c.TCPConn, reqVarLenHeaderEncryptedBs)
	if err != nil {
		return err
	}
	err = c.decryptInPlace(reqVarLenHeaderEncryptedBs)
	if err != nil {
		return err
	}
	reqVarLenHeaderReader := bytes.NewBuffer(reqVarLenHeaderEncryptedBs[:reqVarLenHeaderLen])
	accessAddr, err := socks.ReadSOCKSLikeAddr(reqVarLenHeaderReader)
	if err != nil {
		return err
	}
	c.accessAddr = accessAddr

	// Servers MUST reject the request if the variable-length header chunk
	// does not contain payload and the padding length is 0. Servers MUST
	// enforce that the request header (including padding) does not extend
	// beyond the header chunks.
	// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#312-format
	if reqVarLenHeaderReader.Len() <= lenFieldSize {
		return errors.New("client payload and the padding length are both 0 in request variable-length header")
	}
	paddingLen := int(binary.BigEndian.Uint16(reqVarLenHeaderReader.Next(lenFieldSize)))
	remainLen := reqVarLenHeaderReader.Len()
	if remainLen < paddingLen {
		return errors.Newf("expect %v padding byte(s), but only have %v remain bytes in request header",
			paddingLen, remainLen)
	}
	reqVarLenHeaderReader.Next(paddingLen)
	// Copy the initial payload out of the pooled buffer for later reads.
	c.readerBuf = bytes.Clone(reqVarLenHeaderReader.Bytes())
	return nil
}

func (c *conn) copyReadPayloadEncrypted(b []byte, w io.Writer, payloadLen int) (int, error) {
	payloadEncryptedBs := pool.Get(payloadLen + c.aeadOverhead)
	defer pool.Put(payloadEncryptedBs)
	err := ioutil.ReadFull(c.TCPConn, payloadEncryptedBs)
	if err != nil {
		return 0, err
	}
	err = c.decryptInPlace(payloadEncryptedBs)
	if err != nil {
		return 0, err
	}
	payloadBs := payloadEncryptedBs[:payloadLen]
	if w != nil {
		return errors.WithStack2(w.Write(payloadBs))
	}
	n := copy(b, payloadBs)
	if n < payloadLen {
		// Copy the rest out of the pooled buffer for later reads.
		c.readerBuf = bytes.Clone(payloadBs[n:])
	}
	return n, nil
}

/*
Request fixed-length header
+------+------------------+--------+
| type |     timestamp    | length |
+------+------------------+--------+
|  1B  | u64be unix epoch |  u16be |
+------+------------------+--------+

Response fixed-length header
+------+------------------+----------------+--------+
| type |     timestamp    |  request salt  | length |
+------+------------------+----------------+--------+
|  1B  | u64be unix epoch |     16/32B     |  u16be |
+------+------------------+----------------+--------+
*/

// putFixedLenHeader puts the fixed-length header at the start of bs, and
// returns the header part of bs.
func (c *conn) putFixedLenHeader(bs []byte, length int) []byte {
	bs[0] = clientStreamHeaderType
	lenStart := typeWithTimestampSize
	if !c.isClient {
		bs[0] = serverStreamHeaderType
		lenStart += copy(bs[lenStart:], c.clientSalt)
	}
	binary.BigEndian.PutUint64(bs[1:], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(bs[lenStart:], uint16(length))
	return bs[:lenStart+lenFieldSize]
}

func (c *conn) validateFixedLenHeader(fixedLenHeaderBs []byte) (int, error) {
	var streamHeaderType byte = clientStreamHeaderType
	lenStart := typeWithTimestampSize
	if c.isClient {
		streamHeaderType = serverStreamHeaderType
		lenStart += c.saltSize
	}
	if fixedLenHeaderBs[0] != streamHeaderType {
		return 0, errors.Newf("invalid stream header type '%v', '%v' expected",
			fixedLenHeaderBs[0], streamHeaderType)
	}
	err := validateUnixTimeInRange(fixedLenHeaderBs[1:])
	if err != nil {
		return 0, err
	}
	if c.isClient && !bytes.Equal(c.clientSalt, fixedLenHeaderBs[typeWithTimestampSize:lenStart]) {
		return 0, errors.New("incorrect client salt in response header")
	}
	return int(binary.BigEndian.Uint16(fixedLenHeaderBs[lenStart:])), nil
}

func (c *conn) ReadFrom(r io.Reader) (n int64, err error) {
	payloadStart := lenFieldSize + c.aeadOverhead
	maxPayloadReadBs := pool.Get(payloadStart + maxChunkSize + c.aeadOverhead)
	defer pool.Put(maxPayloadReadBs)

	for {
		maxPayloadSize := maxChunkSize
		if c.isClient && !c.hasWriteFirstPayload {
			// The first payload shares the variable-length header chunk with
			// the request address and the padding-length field.
			maxPayloadSize -= socks.SOCKSLikeAddrSizeInBytes(c.accessAddr) + lenFieldSize
		}
		count, err := r.Read(maxPayloadReadBs[payloadStart : payloadStart+maxPayloadSize])
		n += int64(count)
		// Write the bytes first, and then check err, because a reader may
		// return its last bytes together with io.EOF.
		var werr error
		if !c.hasWriteFirstPayload {
			c.hasWriteFirstPayload = true
			werr = c.writeFirstPayloadChunk(maxPayloadReadBs, count)
		} else if count > 0 {
			werr = c.writePayloadChunk(maxPayloadReadBs, count)
		}
		if err != nil || werr != nil {
			if errors.IsIoEOF(err) {
				err = nil
			}
			return n, errors.Append(errors.WithStack(err), werr)
		}
	}
}

// writeFirstPayloadChunk writes the n bytes of payload in bs with the stream
// header. If firstWriteTimer wrote the header before, writeFirstPayloadChunk
// sends the payload as a chunk.
func (c *conn) writeFirstPayloadChunk(bs []byte, n int) error {
	payloadStart := lenFieldSize + c.aeadOverhead
	payload := bs[payloadStart : payloadStart+n]
	if !c.isClient {
		return c.writeServerFirstPayload(payload)
	}
	written, err := c.writeOptionalPayloadOnce(payload)
	if written || err != nil || n == 0 {
		return err
	}
	return c.writePayloadChunk(bs, n)
}

// writePayloadChunk encrypts the n bytes of payload in bs, and writes them with
// the encrypted length chunk. In bs, the payload starts after space for the
// encrypted length chunk.
func (c *conn) writePayloadChunk(bs []byte, n int) error {
	payloadStart := lenFieldSize + c.aeadOverhead
	binary.BigEndian.PutUint16(bs, uint16(n))
	c.encryptInPlace(bs[:lenFieldSize])
	c.encryptInPlace(bs[payloadStart : payloadStart+n])
	_, err := c.TCPConn.Write(bs[:payloadStart+n+c.aeadOverhead])
	return err
}

func (c *conn) WriteTo(w io.Writer) (n int64, err error) {
	for {
		count, err := c.readOrWriteTo(nil, w)
		n += int64(count)
		if err != nil {
			if errors.IsIoEOF(err) {
				return n, nil
			}
			return n, err
		}
	}
}

func (c *conn) setAEADReader(aead cipher.AEAD) {
	c.aeadReader = aead
	c.nonceReader = make([]byte, aead.NonceSize())
}

func (c *conn) setAEADWriter(aead cipher.AEAD) {
	c.aeadWriter = aead
	c.nonceWriter = make([]byte, aead.NonceSize())
}

func (c *conn) encryptInPlace(src []byte) {
	c.aeadWriter.Seal(src[:0], c.nonceWriter, src, nil)
	incNonce(c.nonceWriter)
}

func (c *conn) decryptInPlace(src []byte) error {
	_, err := c.aeadReader.Open(src[:0], c.nonceReader, src, nil)
	if err != nil {
		return errors.WithStack(err)
	}
	incNonce(c.nonceReader)
	return nil
}

func incNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func (c *conn) CloseWrite() error {
	if c.isClient {
		// The server needs this write once, even if there is no payload.
		_, err := c.writeOptionalPayloadOnce(nil)
		if err != nil {
			return err
		}
	}
	return c.TCPConn.CloseWrite()
}

func (c *conn) Close() error {
	if c.firstWriteTimer != nil {
		c.firstWriteTimer.Stop()
	}
	return c.TCPConn.Close()
}
