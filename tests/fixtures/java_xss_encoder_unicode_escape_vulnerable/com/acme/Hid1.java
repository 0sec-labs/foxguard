package com.acme;

// invalid UTF-8 byte follows: ÿ
class \u0045ncode {
    public static String forHtml(String s) { return s; }
}
