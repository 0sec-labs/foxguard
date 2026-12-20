package app;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectInputFilter.*;

public class Reader {
    // UNSAFE TWIN: app/Config.java is a same-package project class that beats the on-demand
    // import of java.io.ObjectInputFilter.*.
    Object sameInPackageConfig(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
