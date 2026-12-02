import secrets
from cryptography.exceptions import InvalidSignature 
import hashlib
import rsa
from Crypto.Cipher import AES
import hmac

SEQ_LEN = 4
NONCE_LEN = 12
TAG_LEN = 32


##function to convert non negative integer x into big-endian bytes.
##this is needed for for signing and verification functions because HMAC and hashlib do not accept integers
def to_bytes(x: int) -> bytes:
    return x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big") #this ensures the exact byte count needed

#PHASE 1 Functions

##this function produces the cryptographic signature, sk representing the signing key
def sign_ab(sk: rsa.PrivateKey, a_val: int, b_val: int) -> bytes:
    gen = to_bytes(a_val) + to_bytes(b_val)
    return rsa.sign(gen, sk, "SHA-256")

##this checks the validity of the signature, vk representing the verification key
def verify_ab(vk: rsa.PublicKey, a_val: int, b_val: int, sig: bytes) -> bool:
    gen = to_bytes(a_val) + to_bytes(b_val)
    try:
        rsa.verify(gen, sig, vk) 
        return True
    except (rsa.VerificationError, InvalidSignature):
        print(" Invalid Signature Detected!!! ".center(75,'-'))
        return False


##PHASE 2 Functions

#concatinates A || B || v and converst them to bytes for hashing
def key_derivation(a_share: int, b_share: int, v: int) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(to_bytes(a_share) + to_bytes(b_share) + to_bytes(v)).digest()
    return digest[:32], digest[32:] #splites the 64 bytes output to create k1 and k2

#phase 3 class for encryption and hashing of messages
class Phase3Sender:
    def init_phase3(self) -> None:
        self.send_seq = 0
    #hmac hashing computation using the seq, nonce, and ciphertext, with warnings if k2 variable is missing
    def compute_hmac(self, seq_bytes: bytes, nonce_96: bytes, ciphertext: bytes) -> bytes:
        if not hasattr(self, "k2"):
            raise ValueError("Missing k2 from Phase 2")
        if not isinstance(self.k2, bytes) or len(self.k2) != 32:
            raise ValueError("k2 must be 32 bytes")
        return hmac.new(self.k2, seq_bytes + nonce_96 + ciphertext, hashlib.sha256).digest()
    #AES CTR encryption function with error checking and forced big endian integers
    def phase3_encrypt(self, plaintext: bytes) -> bytes:
        if not hasattr(self, "k1") or not isinstance(self.k1, bytes) or len(self.k1) != 32:
            raise ValueError("k1 must be 32 bytes from Phase 2")
        if not hasattr(self, "send_seq"):
            self.init_phase3()
        if self.send_seq < 0 or self.send_seq >= (1 << (SEQ_LEN * 8)):
            raise ValueError("Outgoing sequence number exhausted 4-byte counter")

        seq_bytes = self.send_seq.to_bytes(SEQ_LEN, "big")
        nonce_96 = secrets.token_bytes(NONCE_LEN)

        cipher = AES.new(self.k1, AES.MODE_CTR, nonce=nonce_96)
        ciphertext = cipher.encrypt(plaintext)

        tag = self.compute_hmac(seq_bytes, nonce_96, ciphertext)
        self.send_seq += 1
        return seq_bytes + nonce_96 + ciphertext + tag

#phase 4 message decryption
class Phase4Receiver:
    def init_phase4(self) -> None:
        self.expected_recv_seq = 0
    #hmac recompution to undo hashing
    def recompute_hmac(self, seq_bytes: bytes, nonce_96: bytes, ciphertext: bytes) -> bytes:
        if not hasattr(self, "k2") or not isinstance(self.k2, bytes) or len(self.k2) != 32:
            raise ValueError("k2 must be 32 bytes from Phase 2")
        return hmac.new(self.k2, seq_bytes + nonce_96 + ciphertext, hashlib.sha256).digest()
    #message verification and decryption with seq checker and tag checker to return none if match not found
    def phase4_verify_and_decrypt(self, packet: bytes) -> bytes | None:
        if not hasattr(self, "k1") or not isinstance(self.k1, bytes) or len(self.k1) != 32:
            raise ValueError("k1 must be 32 bytes from Phase 2")
        if not hasattr(self, "expected_recv_seq"):
            self.init_phase4()

        min_len = SEQ_LEN + NONCE_LEN + TAG_LEN
        if len(packet) < min_len:
            return None 
        #setting up math variables
        seq_bytes = packet[:SEQ_LEN]
        nonce_96 = packet[SEQ_LEN : SEQ_LEN + NONCE_LEN]
        ciphertext = packet[SEQ_LEN + NONCE_LEN : -TAG_LEN]
        tag = packet[-TAG_LEN:]

        seq = int.from_bytes(seq_bytes, "big")
        expected_tag = self.recompute_hmac(seq_bytes, nonce_96, ciphertext)

        #here is the time tag checker and next expected sequence checker
        if not hmac.compare_digest(tag, expected_tag) or seq != self.expected_recv_seq:
            print("Error!! Corrupted Data: Ending Session...")
            return None 

        cipher = AES.new(self.k1, AES.MODE_CTR, nonce=nonce_96)
        plaintext = cipher.decrypt(ciphertext)
        self.expected_recv_seq += 1
        return plaintext

class Alice(Phase3Sender, Phase4Receiver):
    def __init__(self, q: int, g: int, p: int): ##handshake initiation, generates a random longterm signing key and public key
        self.q, self.g, self.p = q, g, p
        self.vk, self.sk = rsa.newkeys(2048)
        self.a = secrets.randbelow(q)
        self.A = pow(g, self.a, p) #required math formula listed in phase1 instructions
        self.B = None ##self.B is None until Alice recieves Bob's share
        self.init_phase3()
        self.init_phase4()
        print(" Alice has requested a SecureChat... ".center(75,'-'))

    ##Returns Alice's public share self.A to send to bob
    def send_A(self) -> int:
        return self.A

    #Verifies Bobs signature and aborts if signature fails.
    def receive_B_and_sign(self, B: int, sig_bob: bytes, bob_vk) -> bytes:
        print(" Verifying SecureChat Signatures ".center(75,'-'))
        if not verify_ab(bob_vk, self.A, B, sig_bob):
            raise RuntimeError(" Aborting handshake. Possible Security Threat ".center(75,'!'))
        self.B = B
        return sign_ab(self.sk, self.A, self.B)

    #creates k1 and k2 using the key derivation function
    def phase2(self) -> None:
        if self.B is None or self.a is None:
            raise RuntimeError(" Alice Key Derivation: Missing needed variables for Phase 2 ".center(75,'!'))
        v = pow(self.B, self.a, self.p) #computing shared key using formula v = g^{ab}
        self.k1, self.k2 = key_derivation(self.A, self.B, v)
        #erases a and v
        self.a = 0
        del self.a
        v = 0
        del v


class Bob(Phase3Sender, Phase4Receiver):
    def __init__(self, q: int, g: int, p: int): #initializes Bobs half of the handshake
        self.q, self.g, self.p = q, g, p
        self.vk, self.sk = rsa.newkeys(2048)
        self.b = secrets.randbelow(q)
        self.B = pow(g, self.b, p) #required math formula listed in phase1 instructions
        self.A = None
        self.init_phase3()
        self.init_phase4()
        print(" Bob has accepted SecureChat invitation... ".center(75,'-'))

    ##Stores alices incoming signature and returns bobs signature
    def receive_A_and_reply(self, A: int) -> tuple[int, bytes]:
        self.A = A
        return self.B, sign_ab(self.sk, self.A, self.B)
    
    ##verifies Alices signature
    def verify_alice(self, sig_alice: bytes, alice_vk) -> None:
        print(" Verification Completed ".center(75,'-'))
        if not verify_ab(alice_vk, self.A, self.B, sig_alice):
            raise RuntimeError(" Aborting handshake. Possible Security Threat ".center(75,'!'))
        
    #creates k1 and k2 using the key derivation function
    def phase2(self) -> None:
        if self.A is None or self.b is None:
            raise RuntimeError(" Bob Key Derivation: Missing needed variables for Phase 2 ".center(75,'!'))
        v = pow(self.A, self.b, self.p)#computing shared key using formula v = g^{ab}
        self.k1, self.k2 = key_derivation(self.A, self.B, v)
        #erases b and v
        self.b = 0
        del self.b
        v = 0
        del v

