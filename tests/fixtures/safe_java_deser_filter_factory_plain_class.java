import java.io.InputStream;
import java.io.ObjectInputStream;
import static java.io.ObjectInputFilter.Config.createFilter;

// The same call in a class with no supertype is the JDK's: no finding.
class Streams {
    Object plain(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
