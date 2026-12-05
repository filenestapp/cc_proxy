"""Verify the released and corrected reading with an early local TCP acknowledgment."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import os,socket,ssl,struct,sys,threading,time

binary=Path(sys.argv[1]).resolve()
openssl=sys.argv[2] if len(sys.argv)>2 else "openssl"
with TemporaryDirectory() as folder:
    folder=Path(folder)
    cert,key=folder/'relay.crt',folder/'relay.key'
    run([openssl,'req','-newkey','rsa:2048','-nodes','-x509','-days','2','-subj','/CN=relay.test',
         '-addext','subjectAltName=DNS:relay.test','-addext','basicConstraints=critical,CA:FALSE',
         '-addext','extendedKeyUsage=serverAuth','-keyout',key,'-out',cert],check=True,capture_output=True)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert,key)

    def measure(kind,bad=False):
        with socket.socket() as server:
            server.bind(('127.0.0.1',0))
            server.listen()
            port=server.getsockname()[1]
            def serve():
                try:
                    with server.accept()[0] as sock:
                        sock.settimeout(5)
                        assert sock.recv(1)==bytes([0x17])
                        with context.wrap_socket(sock,server_side=True) as tls:
                            for _ in range(2):
                                frame=b''
                                while len(frame)<12:
                                    block=tls.recv(12-len(frame))
                                    if not block:return
                                    frame+=block
                                version,kind,flags,stream,nonce=struct.unpack('!BBHII',frame)
                                assert (version,kind,flags,stream)==(0,2,1,0)
                                time.sleep(.08)
                                tls.sendall(struct.pack('!BBHII',0,2,2,0,nonce^(1 if bad else 0)))
                except (ssl.SSLError, BrokenPipeError, ConnectionResetError):
                    pass
            peer=threading.Thread(target=serve,daemon=True)
            peer.start()
            result=run([binary,kind,'127.0.0.1',str(port),'relay.test',cert],capture_output=True,text=True,timeout=8)
            peer.join(timeout=6)
            assert not peer.is_alive()
        return result

    previous=measure('before')
    candidate=measure('after')
    assert previous.returncode==candidate.returncode==0,(previous.stderr,candidate.stderr)
    a,b=float(previous.stdout),float(candidate.stdout)
    assert b>=75 and b-a>=55,(a,b)
    wrong=measure('after',bad=True)
    assert wrong.returncode!=0 and not wrong.stdout
    print(f"Early TCP handshake measured {a:.2f} ms. The verified relay answered the timed ping in {b:.2f} ms.")
    print("A response with the wrong nonce was rejected.")
