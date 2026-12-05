package mariadb

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestRenumber(t *testing.T) {
	dump := "CREATE TABLE `t` (`id` int);\n" +
		"INSERT INTO `t` VALUES (1,'backticked `v00012_app` in data is renamed too'),(2,'v00012_app plain');\n" +
		"/*!50013 DEFINER=`v00012`@`localhost` SQL SECURITY DEFINER */\n" +
		"VIEW `v` AS select `v00012_app`.`t`.`id` AS `id` from `v00012_app`.`t`;\n" +
		"/*!50017 DEFINER=`v00012_ro`@`localhost`*/ TRIGGER x;\n" +
		"`v000123_x` `v00012x` `v00012"
	want := "CREATE TABLE `t` (`id` int);\n" +
		"INSERT INTO `t` VALUES (1,'backticked `v00034_app` in data is renamed too'),(2,'v00012_app plain');\n" +
		"/*!50013 DEFINER=`v00034`@`localhost` SQL SECURITY DEFINER */\n" +
		"VIEW `v` AS select `v00034_app`.`t`.`id` AS `id` from `v00034_app`.`t`;\n" +
		"/*!50017 DEFINER=`v00034_ro`@`localhost`*/ TRIGGER x;\n" +
		"`v000123_x` `v00012x` `v00012"
	for name, r := range map[string]io.Reader{
		"whole":       strings.NewReader(dump),
		"byte a time": iotest.OneByteReader(strings.NewReader(dump)),
		"half chunks": iotest.HalfReader(strings.NewReader(dump)),
	} {
		rr, err := Renumber(r, "v00012", "v00034")
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rr)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
	if _, err := Renumber(strings.NewReader(""), "v12", "v00034"); err == nil {
		t.Error("a bad vhost ID was accepted")
	}
}
