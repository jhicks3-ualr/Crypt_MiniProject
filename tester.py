from mini_project import Alice, Bob, SEQ_LEN, NONCE_LEN, TAG_LEN

DEFAULT_Q = 23
DEFAULT_G = 2
#helper function for creating the above params if a user wants to change them
def prompt_params(label: str, default: int) -> int:
    while True:
        raw = input(f"Enter {label} [default value = {default}]: ").strip()
        if raw == "":
            return default
        try:
            value = int(raw, 0)
            if value <= 1:
                print(f"{label} must be greater than 1.")
                continue
            return value
        except ValueError:
            print(f"Invalid integer for {label}. Try Again")

#loop to allow user to keep trying until a valid g is found for g^q mod p = 1
def prompt_generator(q: int, p: int, default: int) -> int:
    while True:
        g = prompt_params(f"g (order-{q} subgroup generator mod {p})", default)
        if not (1 < g < p - 1):
            print(f"Invalid g: must satisfy 1 < g < {p - 1}. Try again.")
            continue
        if pow(g, q, p) != 1:
            print(f"Invalid g: expected g^{q} mod {p} == 1, got {pow(g, q, p)}. Try again.")
            continue
        return g

#function to walk user through configuring new parameters
def configure_params() -> tuple[int, int, int]:
    default_p = 2 * DEFAULT_Q + 1
    print(" Creating Diffie-Hellman Parameters (p = 2q +1) ".center(75,'-'))
    choice = input("Would you like to use the default parameters (q = 23, g = 2, p = 47)? [Y/N]: ").strip().lower()
    if choice in ("", "y", "yes"):
        return DEFAULT_G, default_p, DEFAULT_Q
    q = prompt_params("q (Prime Order)", DEFAULT_Q)
    p = 2* q + 1
    g = prompt_generator(q, p, DEFAULT_G)
    print(f"New Values: q = {q}, p = 2*q + 1 = {p}, g = {g}")
    return q, g, p 

#start up function that performs phase 1 handshake and phase 2 key derivation
def phase_pairing(q: int | None = None, g: int | None = None, p: int | None = None):
    if q is None or g is None or p is None:
        q, g, p = DEFAULT_Q, DEFAULT_G, DEFAULT_P
    alice = Alice(q, g, p) #calls Alice class
    bob = Bob(q, g, p) #calls Bob class
    A = alice.send_A() #sends alices signature to bob
    B, sig_bob = bob.receive_A_and_reply(A) #bob receives alice's signature and prompts bobs response.
    sig_alice = alice.receive_B_and_sign(B, sig_bob, bob.vk)#alice receives and verifies bobs signature
    bob.verify_alice(sig_alice, alice.vk)#bob verifies alices signature

    #phase 2 specific
    print(" Phase 2 Key Derivation Starting ".center(75, "-"))
    alice.phase2()
    bob.phase2()
    return alice, bob

#signature test run on expected parameters
def pass_test():
    print(" SecureChat Session Created ".center(75, "-"))
    print(" Phase 2 Key Derivation Starting ".center(75, "-"))
    alice, bob = phase_pairing()
    print("k1: ", alice.k1.hex())
    print("k2: ", alice.k2.hex())
    print(" Key Derivation Completed ".center(75, "-"))
    return alice, bob

#testing if signature failure is caught
def phase1_fail():
    q, g, p = 23, 2, 47 #randomly selected numbers just to make the math easier for testing
    alice = Alice(q, g, p) #calls Alice class
    bob = Bob(q, g, p) #calls Bob class

    A = alice.send_A()
    B, sig_bob = bob.receive_A_and_reply(A)
    bad_sig_bob = bytearray(sig_bob)
    bad_sig_bob[-1] ^= 1
    sig_alice = alice.receive_B_and_sign(B, bytes(bad_sig_bob), bob.vk)
    bob.verify_alice(sig_alice, alice.vk)

    print(" SecureChat Session Created ".center(75,'-'))


#assertion checker 
def run_check(name: str, fn):
    try:
        fn()
        print(f" Unexpected pass {name}")
    except AssertionError as exc:
        print(f" Triggered {name} -> {exc}")

#k1 length checker to confirm k1 is 32 bytes
def test_k1_length():
    alice, _ = phase_pairing()
    alice.k1 = b"\x00" * 16
    assert isinstance(alice.k1, bytes) and len(alice.k1) == 32, " Error! k1 must be 32 bytes "

#k2 length checker to confirm k1 is 32 bytes
def test_k2_length():
    alice, _ = phase_pairing()
    alice.k2 = b"\x00" * 8
    assert isinstance(alice.k2, bytes) and len(alice.k2) == 32, " Error! k2 must be 32 bytes "

#checks if alice and bobs k1 mismatch
def test_k1_mismatch():
    alice, bob = phase_pairing()
    bob.k1 = bytes([bob.k1[0] ^ 1]) + bob.k1[1:]
    assert alice.k1 == bob.k1, " Error! There is a k1 mismatch "

#checks if alice and bobs k2 mismatch
def test_k2_mismatch():
    alice, bob = phase_pairing()
    bob.k2 = bytes([bob.k2[0] ^ 1]) + bob.k2[1:]    
    assert alice.k2 == bob.k2, " Error! There is a k2 mismatch "

#checks if k1 and k2 are equal
def test_k1_equals_k2():
    alice, _ = phase_pairing()
    alice.k2 = alice.k1    
    assert alice.k1 != alice.k2, " Error! k1 and k2 are identical "

#checks if the a variable is not erased
def test_alice_a_not_erased():
    alice, _ = phase_pairing()
    alice.a = 5   
    assert not hasattr(alice, "a"), " Warning! Alice's private key was not erased "

#checks if the b variable was erased
def test_bob_b_not_erased():
    _, bob = phase_pairing()
    bob.b = 7    
    assert not hasattr(bob, "b"),  " Warning! Bob's private key was not erased "

#checks if the v variable was erased
def test_alice_v_not_erased():
    alice, _ = phase_pairing()
    alice.v = 1
    assert not hasattr(alice, "v"),  " Warning! Alice's shared secret was not erased "

#checks if the v variable was erased
def test_bob_v_not_erased():
    _, bob = phase_pairing()
    bob.v = 1
    assert not hasattr(bob, "v"),  " Warning! Bob's shared secret was not erased "

#standard phase 3 & 4 test with static messages.
def phase3_phase4_pass_test():
    alice, bob = phase_pairing()
    messages = [b"Salu Ca Va Bob!", b"Salu Alice! Ca va bien! Et toi?", b"Tout va tres bien! Pret pour le fin de semaine!"]

    for msg in messages:
        pack = alice.phase3_encrypt(msg)
        ciphertext = pack[SEQ_LEN + NONCE_LEN : -TAG_LEN]
        read = bob.phase4_verify_and_decrypt(pack)
        assert read == msg, f"Expected {msg!r}, got {read!r}"
        print(f"Ciphertext: {ciphertext.hex()}")
        print(f"Fully encrypted message packet: {pack.hex()}")
        print(f"Decrypted Message: {read!r}")
#flipes bits in the ciphertext to trigger error
def test_ciphertext():
    alice, bob = phase_pairing()
    pack = bytearray(alice.phase3_encrypt(b"Secret Injection"))
    pack[-1] ^= 0xFF
    result = bob.phase4_verify_and_decrypt(bytes(pack))
    assert result is not None, "Warning! Ciphertext corruption!"
#shows error if sequence order error is detected.
def test_seq():
    alice, bob  = phase_pairing()
    pkt0 = alice.phase3_encrypt(b"Message 0")
    pkt1 = alice.phase3_encrypt(b"Message 1")

    result = bob.phase4_verify_and_decrypt(pkt1)
    assert result is not None, "Warning! Sequence packet out of order!"
    assert bob.expected_recv_seq == 0, "Expected sequence advanced after failure"
    assert bob.phase4_verify_and_decrypt(pkt0) == b"Message 0"
#triggers a replay attack emulation.
def test_replay_packet():
    alice, bob = phase_pairing()
    pkt0 = alice.phase3_encrypt(b"Replay me")
    assert bob.phase4_verify_and_decrypt(pkt0) == b"Replay me"
    replay = bob.phase4_verify_and_decrypt(pkt0)
    assert replay is not None, "Warning! Replay attack suspected!"
#simulated chat room that allows user to go back and forth as alice or bob
def chat(q: int, g: int, p: int):
    #does phase 1 handshake and phase 2 key derivation
    alice, bob = phase_pairing(q, g, p)
    print("SecureChat Ready. Type /quit at anytime to exit. \n")
    while True:
        who = input("Select your sender: [A]lice | [B]obb | [q]uit: ").strip().lower()
        if who == "q":
            break
        if who not in ("a", "b"):
            print("Invalid Selection. Please enter A for Alice, B for Bob, or q for quit.")
            continue
        msg = input("Message: ")
        if msg.strip().lower() == "/quit":
            break

        #performs phase 3 and 4 encryption/decryption and hashing for each message
        sender, receiver = (alice, bob) if who == "a" else (bob, alice)
        sender_name, receiver_name = ("Alice", "Bob") if who == "a" else ("Bob", "Alice")
        packet = sender.phase3_encrypt(msg.encode("utf-8"))
        ciphertext = packet[SEQ_LEN + NONCE_LEN : -TAG_LEN]
        recovered = receiver.phase4_verify_and_decrypt(packet)

        print(f"[{sender_name} - > {receiver_name}] Ciphertext: {ciphertext.hex()}")
        print(f"[{sender_name} -> {receiver_name}] Full Hashing: {packet.hex()}")

        if recovered is None:
            print(f"[{receiver_name}] Verification Failed! Terminating Session...")
            quit()
        else:
            print(f"[{receiver_name}] Decrypted Message: {recovered.decode('utf-8', errors='replace')}\n")


FAIL_TESTS = [
    ("k1 Length Error", test_k1_length),
    ("k2 Length Error", test_k2_length),
    ("k1 Mismatch", test_k1_mismatch),
    ("k2 Mismatch", test_k2_mismatch),
    ("k1, k2 Comparison", test_k1_equals_k2),
    ("Alice's 'a' Not Erased", test_alice_a_not_erased),
    ("Alice's Shared Secret Not Erased", test_alice_v_not_erased),
    ("Bob's 'b' Not Erased", test_bob_b_not_erased),
    ("Bob's Shared Secret Not Erased", test_bob_v_not_erased),
    ("Phase 3 & 4 Tampered Packet", test_ciphertext),
    ("Phase 3 & 4 Out-of-Order Seq", test_seq),
    ("Phase 3 & 4 Replay Attack", test_replay_packet),
]

def main():
    q, g, p = configure_params()
    list_start = 5

    while True:
        print(" SecureChat Test Menu ".center(75, "*"))
        print(f"Active parameters: q={q}, g={g}, p={p}")
        print("1. Signature Creation and Validation Check.")
        print("2. Message Encryption and Decryption Check.")
        print("3. Chat Room.")
        print("4. Reconfigure q, g, and p.")
        print("5. Signature Failure Test.")
        for index, (label, _) in enumerate(FAIL_TESTS, start=6):
            print(f"{index}. {label}.")
        print("q. Quit")

        selection = input("Enter your selection: ").strip().lower()

        match selection:
            case "1":
                pass_test()
            case "2":
                phase3_phase4_pass_test()
            case "3":
                chat(q, g, p)
            case "4":
                q, g, p = configure_params()
            case "5":
                try:
                    phase1_fail()
                except RuntimeError as exc:
                    print(f"Expected abort caught: {exc}")                

            case _ if selection.isdigit() and 6 <= int(selection) < 6 + len(FAIL_TESTS):
                fail_index = int(selection) - 6
                label, fn = FAIL_TESTS[fail_index]
                run_check(label, fn)
            case "q":
                print("Exiting...")
                break
            case _:
                print("Invalid selection. Try again.")


main()
    
