<?php
namespace Shop;

/* A block comment. */
class Account
{
    private $balance = 0;

    public function withdraw($amount, $force = false)
    {
        if ($amount <= 0 || ($amount > $this->balance && !$force)) {
            throw new \InvalidArgumentException("invalid amount");
        }
        $this->balance -= $amount;
        return $this->balance;
    }
}

function classify(array $values)
{
    $big = 0;
    foreach ($values as $value) {
        if ($value > 100) {
            $big += 2;
        } elseif ($value > 10) {
            $big += 1;
        }
    }
    return $big > 3 ? "many" : "few";
}
