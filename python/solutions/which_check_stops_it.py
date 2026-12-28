def predict(scenario) -> list[str]:
    info = scenario.info()
    signatures = {one["signature"]: one for one in info["signatures"]}

    answers, used = [], set()  # used: the coins and ballots that were accepted so far
    for one in info["attempts"]:
        place, signature = info["places"][one["place"]], signatures[one["signature"]]

        # A signature is valid for one key and one text, and only after the blinding is removed.
        valid = (signature["signed_by"] == place["trusted_key"]
                 and signature["signed_text"] == one["text"]
                 and signature["unblinded"])

        if not valid:
            answers.append("signature")
        elif one["text"] in used:
            answers.append("ledger")
        else:
            answers.append("accepted")
            # Only an accepted attempt goes into the ledger, and only where there is one.
            if place["keeps_ledger"]:
                used.add(one["text"])
    return answers
