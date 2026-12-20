package app;

import java.io.*;

public class Reader {
    // UNSAFE TWIN: app/ObjectInputFilter.java (not in a change-limited scan) beats the java.io wildcard.
    Object read(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
