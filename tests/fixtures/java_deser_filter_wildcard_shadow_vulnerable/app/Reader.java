package app;

import java.io.*;

public class Reader {
    // UNSAFE TWIN: app/ObjectInputFilter.java is a same-package project class that beats the
    // java.io wildcard; its Config.createFilter is not the JDK's.
    Object sameInPackageFilter(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
