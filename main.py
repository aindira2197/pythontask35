class FraudDetectionRuleEngine:
    def __init__(self):
        self.rules = []

    def add_rule(self, rule):
        self.rules.append(rule)

    def detect_fraud(self, transaction):
        for rule in self.rules:
            if rule.apply(transaction):
                return True
        return False


class Rule:
    def __init__(self, condition, action):
        self.condition = condition
        self.action = action

    def apply(self, transaction):
        if self.condition(transaction):
            self.action(transaction)
            return True
        return False


class Transaction:
    def __init__(self, amount, location, time):
        self.amount = amount
        self.location = location
        self.time = time


def high_amount_condition(transaction):
    return transaction.amount > 1000


def suspicious_location_condition(transaction):
    return transaction.location == "High Risk Location"


def suspicious_time_condition(transaction):
    return transaction.time == "Suspicious Time"


def log_fraud_attempt(transaction):
    print(f"Fraud attempt detected: {transaction.amount} at {transaction.location} at {transaction.time}")


def block_transaction(transaction):
    print(f"Transaction blocked: {transaction.amount} at {transaction.location} at {transaction.time}")


engine = FraudDetectionRuleEngine()
engine.add_rule(Rule(high_amount_condition, log_fraud_attempt))
engine.add_rule(Rule(suspicious_location_condition, block_transaction))
engine.add_rule(Rule(suspicious_time_condition, log_fraud_attempt))


transaction1 = Transaction(1500, "Low Risk Location", "Normal Time")
transaction2 = Transaction(500, "High Risk Location", "Normal Time")
transaction3 = Transaction(2000, "Low Risk Location", "Suspicious Time")


print(engine.detect_fraud(transaction1))
print(engine.detect_fraud(transaction2))
print(engine.detect_fraud(transaction3))


class ComplexRule:
    def __init__(self, conditions, action):
        self.conditions = conditions
        self.action = action

    def apply(self, transaction):
        for condition in self.conditions:
            if not condition(transaction):
                return False
        self.action(transaction)
        return True


def complex_condition(transaction):
    return transaction.amount > 500 and transaction.location == "High Risk Location"


engine.add_rule(ComplexRule([high_amount_condition, suspicious_location_condition], block_transaction))
print(engine.detect_fraud(transaction2))