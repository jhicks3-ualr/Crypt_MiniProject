from mini_project import Alice, Bob

def phase_pairing():
    #phase 1 specific
    q, g, p = 23, 2, 47 #randomly selected numbers just to make the math easier for testing
    alice = Alice(q, g, p) #calls Alice class
    bob = Bob(q, g, p) #calls Bob class
    A = alice.send_A()
    B, sig_bob = bob.receive_A_and_reply(A)
    sig_alice = alice.receive_B_and_sign(B, sig_bob, bob.vk)
    bob.verify_alice(sig_alice, alice.vk)

    #phase 2 specific
    print(" Phase 2 Key Derivation Starting ".center(75, "-"))
    alice.phase2()
    bob.phase2()
    return alice, bob

def pass_test():
    print(" SecureChat Session Created ".center(75, "-"))
    print(" Phase 2 Key Derivation Starting ".center(75, "-"))
    alice, bob = phase_pairing()
    print("k1: ", alice.k1.hex())
    print("k2: ", alice.k2.hex())
    print(" Key Derivation Completed ".center(75, "-"))
    return alice, bob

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
]

def main():
    while True:
        print(" SecureChat Test Menu ".center(75,'*'))
        print("1. Full Security Check.")
        print("2. Signature Failure.")
        for index, (label, _) in enumerate(FAIL_TESTS, start=3):
            print(f"{index}. {label}.")
        print("q. Quit")
        selection = input("Enter your selection: ").strip()

        match selection:
            case "1":
                pass_test()
            case "2":
                try:
                    phase1_fail()
                except RuntimeError as exc:
                    print(f"Expected abort caught: {exc}")
            case _ if selection.isdigit() and 3 <= int(selection) <= len(FAIL_TESTS) + 2:
                fail_index = int(selection) - 3
                label, fn = FAIL_TESTS[fail_index]
                run_check(label, fn)
            case "q":
                print("Exiting...")
                quit()
            case _:
                print("Invalide selection. Try again.")


main()
    
