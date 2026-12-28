def predict(scenario) -> list[str]:
    info = scenario.info()

    for place, rules in info["places"].items():
        print(place, rules)
    for one in info["signatures"]:
        print(one)

    answers = []
    for one in info["attempts"]:
        print(one["attempt"], "at the", one["place"], "text:", one["text"], "signature:", one["signature"])
        # TODO: does this signature pass the check at this place?
        # TODO: if it does, what does the ledger say?
        answers.append("accepted")

    # One answer for each attempt, in this order: "accepted", "signature" or "ledger".
    # For now this says that every attempt is accepted.
    return answers
