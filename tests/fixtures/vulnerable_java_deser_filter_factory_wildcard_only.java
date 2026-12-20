import java.io.*;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// a wildcard import alone does not prove the name is the JDK's (a same-package class beats it),
// and a single-file scan has no project index to rule that out.
class Streams {
    Object wildcardOnly(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
