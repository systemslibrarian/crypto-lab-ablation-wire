def predict(scenario) -> list[bool]:
    info = scenario.info()
    answers = []

    for number, case in enumerate(info["cases"], 1):
        layers = ["key_agreement", "authenticate", "aead", "transport", "ratchet"]
        print(number, case["adversary"], "| KEM:", case["kem"], "| nonce repeats:", case["nonce_reuse"])
        print("   on: ", [layer for layer in layers if case[layer]])
        print("   off:", [layer for layer in layers if not case[layer]])

        # TODO: decide whether this adversary reads the first message.
        # What can it do that the others cannot? Which layers stand in its way?
        answers.append(False)

    # One answer for each case, in this order: True if the adversary reads the message.
    # For now this says that nobody can.
    return answers
