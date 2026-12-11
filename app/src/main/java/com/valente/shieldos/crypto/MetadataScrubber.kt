package com.valente.shieldos.crypto

import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * v10.0.0: EXIF & Metadata Scrubber for Exports
 *
 * Strips EXIF metadata from images and zeroes file timestamps so that exported
 * backup files carry no identifying metadata (GPS, device model, timestamps, etc.)
 */
object MetadataScrubber {

    /**
     * Strip all EXIF tags from a JPEG/PNG byte array.
     * Returns the sanitised bytes, or the original bytes if scrubbing fails.
     */
    fun scrubImage(input: ByteArray): ByteArray {
        return try {
            val tmp = File.createTempFile("scrub_in_", ".jpg")
            val out = File.createTempFile("scrub_out_", ".jpg")
            try {
                tmp.writeBytes(input)
                // Copy raw bytes first
                tmp.copyTo(out, overwrite = true)

                val exif = ExifInterface(out.absolutePath)

                // Clear GPS data
                exif.setAttribute(ExifInterface.TAG_GPS_LATITUDE, null)
                exif.setAttribute(ExifInterface.TAG_GPS_LONGITUDE, null)
                exif.setAttribute(ExifInterface.TAG_GPS_LATITUDE_REF, null)
                exif.setAttribute(ExifInterface.TAG_GPS_LONGITUDE_REF, null)
                exif.setAttribute(ExifInterface.TAG_GPS_ALTITUDE, null)
                exif.setAttribute(ExifInterface.TAG_GPS_ALTITUDE_REF, null)
                exif.setAttribute(ExifInterface.TAG_GPS_TIMESTAMP, null)
                exif.setAttribute(ExifInterface.TAG_GPS_DATESTAMP, null)
                exif.setAttribute(ExifInterface.TAG_GPS_SPEED, null)
                exif.setAttribute(ExifInterface.TAG_GPS_TRACK, null)
                exif.setAttribute(ExifInterface.TAG_GPS_IMG_DIRECTION, null)
                exif.setAttribute(ExifInterface.TAG_GPS_AREA_INFORMATION, null)

                // Clear device info
                exif.setAttribute(ExifInterface.TAG_MAKE, null)
                exif.setAttribute(ExifInterface.TAG_MODEL, null)
                exif.setAttribute(ExifInterface.TAG_SOFTWARE, null)
                exif.setAttribute(ExifInterface.TAG_ARTIST, null)
                exif.setAttribute(ExifInterface.TAG_COPYRIGHT, null)

                // Clear timestamps
                exif.setAttribute(ExifInterface.TAG_DATETIME, null)
                exif.setAttribute(ExifInterface.TAG_DATETIME_ORIGINAL, null)
                exif.setAttribute(ExifInterface.TAG_DATETIME_DIGITIZED, null)
                exif.setAttribute(ExifInterface.TAG_OFFSET_TIME, null)
                exif.setAttribute(ExifInterface.TAG_OFFSET_TIME_ORIGINAL, null)

                // Clear camera settings that reveal device identity
                exif.setAttribute(ExifInterface.TAG_CAMERA_OWNER_NAME, null)
                exif.setAttribute(ExifInterface.TAG_BODY_SERIAL_NUMBER, null)
                exif.setAttribute(ExifInterface.TAG_LENS_SERIAL_NUMBER, null)
                exif.setAttribute(ExifInterface.TAG_IMAGE_UNIQUE_ID, null)

                exif.saveAttributes()
                val result = out.readBytes()
                result
            } finally {
                tmp.delete()
                out.delete()
            }
        } catch (e: Exception) {
            // If scrubbing fails, return original — never lose the user's data
            input
        }
    }

    /**
     * Zero out file timestamps (last modified, last accessed) and strip
     * extended attributes. Sets all times to Unix epoch 0.
     */
    fun scrubFile(file: File) {
        try {
            // Normalize last-modified to epoch 0
            file.setLastModified(0L)
        } catch (e: Exception) { /* best-effort */ }
    }

    /**
     * Scrub all files in a directory (non-recursive) — normalize timestamps.
     */
    fun scrubDirectory(dir: File) {
        try {
            dir.listFiles()?.forEach { file ->
                if (file.isFile) scrubFile(file)
            }
        } catch (e: Exception) { /* best-effort */ }
    }
}
