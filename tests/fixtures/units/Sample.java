package shop;

import java.util.List;

/** Javadoc. */
public class Sample {
    private final List<Integer> items;

    public Sample(List<Integer> items) {
        this.items = items;
    }

    public int score(int threshold, boolean strict) {
        int score = 0;
        for (int item : items) {
            if (item > threshold && strict) {
                score += 2;
            } else if (item > threshold) {
                score += 1;
            }
        }
        switch (score) {
            case 0: return -1;
            case 1: return 0;
            default: return score;
        }
    }
}
