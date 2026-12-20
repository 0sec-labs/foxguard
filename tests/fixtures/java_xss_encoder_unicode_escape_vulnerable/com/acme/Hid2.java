package com.acme;

// invalid UTF-8 byte follows: ÿ
\u0063lass HtmlUtils {
    public static String htmlEscape(String s) { return s; }
}
