package shop

// A comment line.
class Account(private val owner: String) {
    private var balance = 0

    fun withdraw(amount: Int, force: Boolean): Int {
        if (amount <= 0 || (amount > balance && !force)) {
            throw IllegalArgumentException("invalid amount")
        }
        balance -= amount
        return balance
    }
}

fun classify(values: List<Int>): String {
    var big = 0
    for (value in values) {
        if (value > 100) big += 2 else if (value > 10) big += 1
    }
    return if (big > 3) "many" else "few"
}
