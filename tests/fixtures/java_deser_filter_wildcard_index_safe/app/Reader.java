package app;

import java.io.*;

public class Reader {
    // SAFE TWIN: with a project index and no project class named ObjectInputFilter, the java.io
    // wildcard is the JDK's.
    Object wildcardWithIndex(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }

    // SAFE TWIN: a complete index proves no project type or package shadows `java`.
    Object fullyQualified(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(java.io.ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
