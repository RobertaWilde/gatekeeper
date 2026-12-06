/*
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package escape

import (
	"errors"
	"io"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
)

// LoadConstraints reads one or more YAML/JSON documents from reader. A
// Kubernetes List document is expanded into its items. Each document is
// converted into the analyzer's Constraint model.
func LoadConstraints(reader io.Reader) ([]*Constraint, error) {
	decoder := yaml.NewYAMLOrJSONDecoder(reader, 1<<20)
	var constraints []*Constraint
	for {
		object := &unstructured.Unstructured{}
		if err := decoder.Decode(object); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if object.Object == nil {
			continue
		}
		documents := []*unstructured.Unstructured{object}
		if object.GetKind() == "List" {
			items, found, err := unstructured.NestedSlice(object.Object, "items")
			if err != nil {
				return nil, err
			}
			if found {
				documents = nil
				for _, item := range items {
					itemMap, ok := item.(map[string]interface{})
					if !ok {
						continue
					}
					documents = append(documents, &unstructured.Unstructured{Object: itemMap})
				}
			}
		}
		for _, document := range documents {
			constraint, err := ConstraintFromUnstructured(document)
			if err != nil {
				return nil, err
			}
			constraints = append(constraints, constraint)
		}
	}
	return constraints, nil
}
