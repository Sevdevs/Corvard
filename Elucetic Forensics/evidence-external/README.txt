Elucetic Forensics: external evidence folder (default, empty)

To analyse large evidence where it is (for example disk images on an external
drive), point Elucetic at that folder instead of this one. Create a file named .env
next to docker-compose.yml containing, for example:

    ELUCETIC_EXTERNAL_EVIDENCE=E:/Elucetic-Collections

then open Elucetic.exe again. The folder is mounted read-only. Files in it appear in
the evidence inbox marked "External" and are hashed, sealed and analysed in place,
never copied. If the drive is not connected when Elucetic starts, Elucetic uses this
empty folder instead and tells you.
