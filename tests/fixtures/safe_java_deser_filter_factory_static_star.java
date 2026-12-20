import java.io.InputStream;
import java.io.ObjectInputStream;
import static java.io.ObjectInputFilter.Config.*;

// The filter factory is the JDK's: no finding.
class Streams {
    Object viaStaticStar(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
