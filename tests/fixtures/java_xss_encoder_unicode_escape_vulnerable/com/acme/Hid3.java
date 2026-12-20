package com.acme;

// invalid UTF-8 byte follows: ÿ
\uu0063lass StringEscapeUtils {
    public static String escapeHtml4(String s) { return s; }
}
