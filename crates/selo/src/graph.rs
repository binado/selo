use std::{
    collections::{BTreeSet, HashMap},
    fmt,
};

use dagr::{Dag, Node, WouldCycle};

use crate::RelPath;

/// Outputs and sources form a cycle.
///
/// [`cycle`](Self::cycle) lists the paths along the cycle in data-flow order
/// (each path is a source of the next) and repeats the first path at the
/// end. An output that lists itself as a source gives a cycle of two equal
/// paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleError {
    cycle: Vec<RelPath>,
}

impl CycleError {
    /// The paths along the cycle, starting and ending with the same path.
    #[must_use]
    pub fn cycle(&self) -> &[RelPath] {
        &self.cycle
    }
}

impl fmt::Display for CycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let [only, _] = self.cycle.as_slice() {
            return write!(f, "output '{only}' lists itself as a source");
        }
        f.write_str("dependency cycle: ")?;
        for (index, path) in self.cycle.iter().enumerate() {
            if index > 0 {
                f.write_str(" -> ")?;
            }
            write!(f, "{path}")?;
        }
        Ok(())
    }
}

impl std::error::Error for CycleError {}

/// Every output and source path as a node, with an edge from each source to
/// the outputs recorded from it. Nodes are numbered in path order.
#[derive(Clone, Debug)]
pub(crate) struct Graph {
    pub(crate) dag: Dag,
    paths: Vec<RelPath>,
    nodes: HashMap<RelPath, Node>,
}

impl Graph {
    pub(crate) fn build<'a, I, S>(specs: I) -> Result<Self, CycleError>
    where
        I: IntoIterator<Item = (&'a RelPath, S)>,
        S: IntoIterator<Item = &'a RelPath>,
    {
        let mut edges: Vec<(&RelPath, Vec<&RelPath>)> = specs
            .into_iter()
            .map(|(output, sources)| (output, sources.into_iter().collect()))
            .collect();
        edges.sort_by_key(|(output, _)| *output);
        let all: BTreeSet<&RelPath> = edges
            .iter()
            .flat_map(|(output, sources)| std::iter::once(*output).chain(sources.iter().copied()))
            .collect();
        let paths: Vec<RelPath> = all.into_iter().cloned().collect();
        let nodes: HashMap<RelPath, Node> = paths
            .iter()
            .enumerate()
            .map(|(index, path)| (path.clone(), Node::new(index)))
            .collect();

        let mut dag = Dag::with_nodes(paths.len());
        for (output, sources) in edges {
            let child = nodes[output];
            for source in sources {
                if let Err(WouldCycle { parent, child }) = dag.add_edge(nodes[source], child) {
                    let mut cycle = dag.path(child, parent).unwrap_or_else(|| vec![parent]);
                    cycle.push(child);
                    return Err(CycleError {
                        cycle: cycle
                            .into_iter()
                            .map(|node| paths[node.index()].clone())
                            .collect(),
                    });
                }
            }
        }
        Ok(Self { dag, paths, nodes })
    }

    pub(crate) fn path(&self, node: Node) -> &RelPath {
        &self.paths[node.index()]
    }

    pub(crate) fn node(&self, path: &RelPath) -> Node {
        self.nodes[path]
    }
}
