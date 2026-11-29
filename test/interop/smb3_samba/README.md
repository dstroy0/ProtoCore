# SMB 3.1.1 interop (real Samba)

A **manual interop test on the wire** for the SMB2/3 client (`src/network_drivers/application/smb`). It
drives the real `smb_client` engine over a live TCP socket, against a real Samba (or Windows) server. It
proves that a full SMB 3.1.1 session works from end to end against an implementation from a third party.
The host mock in `test/test_smb_client` cannot prove that.

What it proves: the negotiation of dialect **3.1.1** and the **preauth integrity** hash chain work with the
server. So do the **signing key from SP800-108**, the **AES-128-CMAC** message signature and the **NTLMSSP
MIC**. On success, the client does the authentication, writes a file with a CMAC signature that the
server accepts, and reads it back, byte for byte.

This is not a CI unit test, because it needs a server that runs. Thus it is not in the `pio` environment
matrix.

## 1. Stand up a test Samba (forced to 3.1.1 + mandatory signing)

Each Samba works. To make the test useful, force the strongest settings. Run Samba as a usual user on a
high port (no root necessary). Put this in `smb.conf`, with all paths under a work directory `$BASE`:

```ini
[global]
   server min protocol = SMB3_11
   server max protocol = SMB3_11
   server signing = mandatory
   smb ports = 4455
   security = user
   passdb backend = tdbsam:BASE/passdb.tdb
   private dir = BASE/private
   state directory = BASE/state
   cache directory = BASE/cache
   lock directory = BASE/lock
   pid directory = BASE/pid
   ncalrpc dir = BASE/ncalrpc
   log file = BASE/log.smbd
[pcshare]
   path = BASE/share
   read only = no
   valid users = YOURUSER
```

```sh
# create the state dirs, then add the Samba account (non-root, into the private passdb):
printf 'SmbPass123!\nSmbPass123!\n' | pdbedit --configfile="$BASE/smb.conf" -a -u "$USER" -t
# start it (unprivileged, high port):
smbd -s "$BASE/smb.conf" -D
```

## 2. Build the driver (host g++, never on a Windows mount)

Compile `smb_interop.cpp` with the SMB and crypto sources and the native mock files:

```sh
SMB=src/services/smb; CR=src/crypto
g++ -std=c++14 -O1 -DPROTOCORE_ENABLE_SMB=1 -Isrc -Itest/mocks -o /tmp/smb_interop \
  test/interop/smb3_samba/smb_interop.cpp \
  $SMB/smb2.cpp $SMB/ntlm.cpp $SMB/ntlmssp.cpp $SMB/spnego.cpp $SMB/smb_client.cpp \
  $CR/md.cpp $CR/sha256.cpp $CR/hmac_sha256.cpp $CR/kdf.cpp $CR/aes_cmac.cpp $CR/sha512.cpp
```

## 3. Run

```sh
SMB_HOST=127.0.0.1 SMB_PORT=4455 SMB_USER="$USER" SMB_PASS='SmbPass123!' \
  SMB_SHARE='\\127.0.0.1\pcshare' SMB_PATH=interop.txt /tmp/smb_interop
```

Expected (exit 0):

```
smb_open -> 0
  signing_active=1 algo=AES-CMAC
smb_write -> 0 (74 bytes)
smb_read -> 0 (74 bytes) match=YES
```

`algo=AES-CMAC` and `match=YES` against a Samba with `server signing = mandatory` means that a real server
accepted the CMAC signatures and the NTLMSSP MIC. As a negative check, change one byte of the MIC
(`protocore_ntlm_mic`). Then Samba rejects the logon with `STATUS_LOGON_FAILURE`, and that proves that the
server actually verifies it. A test against **Samba 4.19.5** verified it.
