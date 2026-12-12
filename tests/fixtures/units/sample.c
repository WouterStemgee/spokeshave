#include <stdio.h>

/* A block comment. */
static int clamp(int value, int low, int high)
{
    if (value < low) {
        return low;
    }
    return value > high ? high : value;
}

int count_big(const int *values, int length)
{
    int big = 0;
    for (int i = 0; i < length; i++) {
        if (values[i] > 100 && values[i] < 1000) {
            big++;
        } else if (values[i] > 10 || values[i] < -10) {
            big += 2;
        }
    }
    return big;
}
