package app;

import java.io.*;

public class Reader {
    // Safe in a full scan (no project class of that name); not provable from a change-limited scan.
    Object read(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
