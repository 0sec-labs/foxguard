import java.io.ObjectInputFilter;
import java.io.InputStream;
import java.io.ObjectInputStream;

// The filter factory is the JDK's by explicit import: no finding, in any scan.
class Streams {
    Object viaExplicitImport(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
