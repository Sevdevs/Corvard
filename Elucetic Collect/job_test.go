package main

import "testing"

func TestParseJob(t *testing.T) {
	j, err := ParseJob([]byte(`{"examiner":" Heinz ","case_reference":"WF-2026-0001","memory":true,"triage":true,"disk":"boot","output":"E:\\Elucetic-Collections"}`))
	if err != nil || j.Examiner != "Heinz" || j.What() != "memory, triage artefacts, an image of the Windows disk" {
		t.Fatalf("%+v %v", j, err)
	}
	for _, bad := range []string{
		`{"memory":true}`,
		`{"examiner":"H"}`,
		`{"examiner":"H","memory":true,"disk":"0"}`,
		`{"examiner":"H\u0007","memory":true}`,
		`{"examiner":"H","case_reference":"x;y","memory":true}`,
		`{"examiner":"H","memory":true,"output":"relative\\dir"}`,
		`{"examiner":"H","memory":true,"output":"E:\\x\\..\\..\\Windows"}`,
		`{"examiner":"H","memory":true,"output":"\\\\server\\share"}`,
		`not json`,
	} {
		if _, err := ParseJob([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
