package com.acme;

// invalid UTF-8 byte follows: ÿ
// class Bogus is only a comment
class /* c */ Encode {
    public static String forHtml(String s) {
        return s;
    }
}
