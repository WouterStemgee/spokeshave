// A comment line.
class Account {
  int balance;

  Account(this.balance);

  int withdraw(int amount, {bool force = false}) {
    if (amount <= 0 || (amount > balance && !force)) {
      throw ArgumentError('invalid amount');
    }
    balance -= amount;
    return balance;
  }
}

String classify(List<int> values) {
  var big = 0;
  for (final value in values) {
    if (value > 100) {
      big += 2;
    } else if (value > 10) {
      big += 1;
    }
  }
  return big > 3 ? 'many' : 'few';
}
