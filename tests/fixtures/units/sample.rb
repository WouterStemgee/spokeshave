# A comment line.
class Account
  def initialize(owner, balance = 0)
    @owner = owner
    @balance = balance
  end

  def withdraw(amount, force: false)
    if amount <= 0 || (amount > @balance && !force)
      raise ArgumentError, "invalid amount"
    end
    @balance -= amount
  end
end

def classify(values)
  big = 0
  values.each do |value|
    if value > 100
      big += 2
    elsif value > 10
      big += 1
    end
  end
  big > 3 ? "many" : "few"
end
