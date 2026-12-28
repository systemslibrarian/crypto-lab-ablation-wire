def predict(scenario) -> list[bool]:
    return [reads_it(case) for case in scenario.info()["cases"]]


def reads_it(case):
    # A repeated nonce is only a problem when the key repeats too. The ratchet changes the key.
    same_stream = case["nonce_reuse"] and not case["ratchet"]
    # First ask whether the bytes on the wire are enough. Then every adversary reads the message.
    if not case["key_agreement"] or not case["aead"] or same_stream:
        return True

    # The wire alone is not enough. Now each adversary needs its own gap.
    if case["adversary"] == "A2":
        return not case["authenticate"]
    if case["adversary"] == "A3":
        return not case["ratchet"]
    if case["adversary"] == "A4":
        return case["kem"] == "x25519"
    return False  # A1 can only watch
