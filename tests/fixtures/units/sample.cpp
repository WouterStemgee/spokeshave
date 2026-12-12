#include <vector>

// A comment line.
class Account {
public:
    explicit Account(int balance) : balance_(balance) {}

    int withdraw(int amount, bool force) {
        if (amount <= 0 || (amount > balance_ && !force)) {
            throw 1;
        }
        balance_ -= amount;
        return balance_;
    }

private:
    int balance_;
};

int classify(const std::vector<int>& values) {
    int big = 0;
    for (int value : values) {
        switch (value % 3) {
            case 0: big += 2; break;
            case 1: big += 1; break;
            default: break;
        }
    }
    return big > 3 ? 1 : 0;
}
