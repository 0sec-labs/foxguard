package app;

import java.io.*;
// the escape ends this comment: \u000a import com.acme.ObjectInputFilter;

public class Reader {
    // UNSAFE TWIN: the import after the escaped line break is live Java, but the parse tree reads it as comment text.
    Object read(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
