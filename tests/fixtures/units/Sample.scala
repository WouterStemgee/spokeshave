package shop

// A comment line.
class Account(owner: String) {
  private var balance = 0

  def withdraw(amount: Int, force: Boolean): Int = {
    if (amount <= 0 || (amount > balance && !force)) {
      throw new IllegalArgumentException("invalid amount")
    }
    balance -= amount
    balance
  }
}

object Classify {
  def classify(values: Seq[Int]): String = {
    var big = 0
    for (value <- values) {
      if (value > 100) big += 2
      else if (value > 10) big += 1
    }
    if (big > 3) "many" else "few"
  }
}
