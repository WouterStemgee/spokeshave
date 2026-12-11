using System;

namespace Shop
{
    // A comment
    public class Sample
    {
        public int Score(int a, int b, int c)
        {
            if (a > b || b > c)
            {
                return a;
            }
            return c ?? 0;
        }
    }
}
