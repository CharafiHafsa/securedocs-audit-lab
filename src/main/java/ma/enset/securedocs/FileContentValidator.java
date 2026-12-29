package ma.enset.securedocs;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipEntry;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.MemoryCacheImageInputStream;

import org.apache.pdfbox.pdfparser.PDFParser;
import org.apache.pdfbox.io.RandomAccessReadBuffer;
import org.apache.poi.xwpf.usermodel.XWPFDocument;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public final class FileContentValidator {

    private static final Set<String> TYPES =
        Set.of("pdf", "docx", "png", "jpg", "txt");

    private FileContentValidator() {}

    private static ResponseStatusException bad() {
        return new ResponseStatusException(
            HttpStatus.BAD_REQUEST,
            "Nom ou contenu du fichier non conforme"
        );
    }

    // Validate filename and allowed extension
    public static String extension(String filename) {

        if (filename == null || filename.isBlank()
                || filename.length() > 150
                || filename.contains("/")
                || filename.contains("\\")
                || filename.startsWith(".")
                || filename.chars().anyMatch(Character::isISOControl)) {
            throw bad();
        }

        int dot = filename.lastIndexOf('.');

        if (dot <= 0 || dot == filename.length() - 1) {
            throw bad();
        }

        String ext = filename.substring(dot + 1)
            .toLowerCase(Locale.ROOT);

        if (!TYPES.contains(ext)) {
            throw bad();
        }

        return ext;
    }

    // Validate the actual file content
    public static String validate(String filename, byte[] data) {

        String ext = extension(filename);

        if (data == null || data.length == 0
                || data.length > 10L * 1024 * 1024) {
            throw bad();
        }

        boolean valid = switch (ext) {
            case "pdf" -> isPdf(data);
            case "docx" -> isDocx(data);
            case "png" -> isImage(data, "PNG");
            case "jpg" -> isImage(data, "JPEG");
            case "txt" -> isText(data);
            default -> false;
        };

        if (!valid) {
            throw bad();
        }

        return ext;
    }

    // Real PDF parsing
    private static boolean isPdf(byte[] data) {

        try (
            var input = new RandomAccessReadBuffer(data);
            var document = new PDFParser(input).parse(false)
        ) {
            return !document.isEncrypted()
                && document.getNumberOfPages() > 0
                && document.getNumberOfPages() <= 500;

        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    // Real image decoding
    private static boolean isImage(
        byte[] data, String expectedFormat
    ) {
        try (var input = new MemoryCacheImageInputStream(
                new ByteArrayInputStream(data))) {

            Iterator<ImageReader> readers =
                ImageIO.getImageReaders(input);

            if (!readers.hasNext()) {
                return false;
            }

            ImageReader reader = readers.next();

            try {
                if (!reader.getFormatName()
                        .equalsIgnoreCase(expectedFormat)) {
                    return false;
                }

                reader.setInput(input, true, true);

                int width = reader.getWidth(0);
                int height = reader.getHeight(0);

                if (width <= 0 || height <= 0
                        || width > 10000 || height > 10000
                        || (long) width * height > 16000000L) {
                    return false;
                }

                return reader.read(0) != null;

            } finally {
                reader.dispose();
            }

        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    // Validate DOCX archive before XML parsing
    private static boolean isDocx(byte[] data) {

        Set<String> entries = new HashSet<>();
        long totalSize = 0;
        int entryCount = 0;

        try (var zip = new ZipInputStream(
                new ByteArrayInputStream(data))) {

            ZipEntry entry;
            byte[] buffer = new byte[8192];

            while ((entry = zip.getNextEntry()) != null) {

                if (++entryCount > 1000) {
                    return false;
                }

                if (!entries.add(entry.getName())) {
                    return false;
                }

                if (entry.getName().toLowerCase(Locale.ROOT)
                        .endsWith("vbaproject.bin")) {
                    return false;
                }

                int count;

                while ((count = zip.read(buffer)) != -1) {
                    totalSize += count;

                    if (totalSize > 50L * 1024 * 1024) {
                        return false;
                    }
                }

                zip.closeEntry();
            }

        } catch (IOException | RuntimeException e) {
            return false;
        }

        if (!entries.contains("[Content_Types].xml")
                || !entries.contains("_rels/.rels")
                || !entries.contains("word/document.xml")) {
            return false;
        }

        // Parse the actual Word document
        try (var document = new XWPFDocument(
                new ByteArrayInputStream(data))) {

            String contentType =
                document.getPackagePart().getContentType();

            return contentType.equals(
                "application/vnd.openxmlformats-officedocument"
                + ".wordprocessingml.document.main+xml"
            )
                && document.getDocument() != null
                && document.getDocument().getBody() != null;

        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    // Validate UTF-8 text
    private static boolean isText(byte[] data) {

        try {
            String content = StandardCharsets.UTF_8
                .newDecoder()
                .decode(ByteBuffer.wrap(data))
                .toString();

            return content.chars().noneMatch(c ->
                Character.isISOControl(c)
                && c != '\n'
                && c != '\r'
                && c != '\t'
            );

        } catch (java.nio.charset.CharacterCodingException e) {
            return false;
        }
    }
}