import Foundation

// A comment line.
class Account {
    private var balance: Int

    init(balance: Int) {
        self.balance = balance
    }

    func withdraw(amount: Int, force: Bool) throws -> Int {
        if amount <= 0 || (amount > balance && !force) {
            throw NSError(domain: "shop", code: 1)
        }
        balance -= amount
        return balance
    }
}

func classify(_ values: [Int]) -> String {
    var big = 0
    for value in values {
        if value > 100 {
            big += 2
        } else if value > 10 {
            big += 1
        }
    }
    return big > 3 ? "many" : "few"
}
